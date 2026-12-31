//! Native macOS Apple `Virtualization.framework` microVM runtime (`AppleVzRuntime`).
//!
//! Runs real hardware-isolated Linux microVMs directly on macOS (Apple Silicon
//! and Intel) without Docker, Colima, Podman, or QEMU:
//!
//! - Boots a Linux kernel via `VZLinuxBootLoader` with a private copy-on-write
//!   ext4 rootfs cloned via [`mabox_storage::clone_file_cow`] (APFS `clonefile`).
//! - Speaks the exact same binary [`mabox_protocol`] and `mabox-guest-agent`
//!   protocol as cloud [`crate::FirecrackerRuntime`] over native Virtio-VSOCK
//!   (port 1024 for exec/files, port 1025 for built-in `mabox-proxy` egress +
//!   placeholder secret injection with zero guest NIC, port 1026 for ingress).
//! - Supports hardware VM `pause`, `resume`, memory ballooning, and on macOS
//!   14+ Apple Silicon full CPU + RAM snapshots via `saveMachineStateTo` /
//!   `restoreMachineStateFrom`, paired with O(1) APFS `CoW` disk clones for
//!   instant forks.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::env;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use mabox_control::{
    GoldenSnapshotRef, MountKind, MountWriteMode, NetworkAction, ProfileCatalog, SandboxPolicy,
    TemplateOciMetadata, TemplateSpec,
};
use mabox_core::{SandboxId, SandboxSpec};
use mabox_proxy::{
    AuditCallback, EgressProxyServer, ProxyAuditEvent, ProxyDecision, ProxyError, ProxyServerHandle,
};
use mabox_storage::{LayerStore, StorageError, clone_file_cow, format_cas_ref, parse_cas_ref};
use serde::{Deserialize, Serialize};

use super::{
    ActiveExecProcess, CheckpointRef, ExecRequest, ExecSignal, GUEST_AGENT_PORT,
    GUEST_EGRESS_PROXY_PORT, GUEST_PROXY_ENV_URL, GuestAgentClient, GuestAgentError,
    GuestArchiveStats, GuestDirEntry, GuestExecResult, GuestExecSignalResult, GuestFileData,
    GuestOutputStream, GuestPathStat, RuntimeControl, SandboxTelemetrySnapshot,
    TemplateBuildOutcome, template_builder,
};

#[cfg(target_os = "macos")]
const VZ_HELPER_SWIFT_SOURCE: &str = include_str!("vz_helper.swift");

#[cfg(target_os = "macos")]
const VZ_ENTITLEMENTS_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.virtualization</key>
    <true/>
</dict>
</plist>
"#;

/// Default Linux kernel command line passed to `VZLinuxBootLoader`.
pub const DEFAULT_VZ_BOOT_ARGS: &str =
    "console=hvc0 root=/dev/vda rw panic=1 reboot=t quiet init=/sbin/mabox-init";

const GUEST_PROXY_CA_PATH: &str = "/etc/mabox/proxy-ca.pem";
const STAGE_MOUNT_TAG: &str = "mabox_stage";
const STAGE_GUEST_DIR: &str = "/mnt/mabox_stage";
const POLL_BACKOFF_INITIAL: Duration = Duration::from_millis(1);
const POLL_BACKOFF_MAX: Duration = Duration::from_millis(8);

/// Fixed logical size (64 GiB sparse) for the secondary `/dev/vdb` data block
/// disk so every `MountKind::Block` worktree disk matches the cached Golden
/// Snapshot's device geometry while occupying zero bytes until written.
pub const DEFAULT_DATA_DISK_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// Hard Apple Silicon `Virtualization.framework` & macOS SLA concurrency limit
/// for simultaneously running macOS guest VMs on one physical Mac host.
///
/// Linux microVMs on the same Mac host are NOT subject to this limit.
pub const APPLE_MAX_CONCURRENT_MACOS_VMS: usize = 2;

const DEFAULT_MACOS_SLOT_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const WARM_CACHE_MOUNT_TAG: &str = "mabox_cache";

/// Guest operating system booted inside `mabox-vz-helper`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VzGuestOs {
    #[default]
    Linux,
    MacOs,
}

/// Discovered local macOS guest image bundle (compatible with Apple Silicon
/// `VZMacOSBootLoader` + `VZMacPlatformConfiguration` + APFS `CoW` cloning).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MacosGuestImageBundle {
    pub dir: PathBuf,
    pub disk_image: PathBuf,
    pub auxiliary_storage: PathBuf,
    pub hardware_model: PathBuf,
    pub machine_identifier: Option<PathBuf>,
    pub golden_vmstate: Option<PathBuf>,
}

/// Validates and loads a macOS guest image bundle directory containing
/// `disk.img`, `aux.img`, and `hardware-model.bin`.
#[must_use]
pub fn load_macos_image_bundle(dir: &Path) -> Option<MacosGuestImageBundle> {
    if !dir.is_dir() {
        return None;
    }
    let disk_image = dir.join("disk.img");
    let auxiliary_storage = dir.join("aux.img");
    let hardware_model = dir.join("hardware-model.bin");
    if !disk_image.is_file() || !auxiliary_storage.is_file() || !hardware_model.is_file() {
        return None;
    }
    let machine_identifier = dir.join("machine-id.bin");
    let golden_vmstate = dir.join("vmstate.vz");
    Some(MacosGuestImageBundle {
        dir: dir.to_path_buf(),
        disk_image,
        auxiliary_storage,
        hardware_model,
        machine_identifier: machine_identifier.is_file().then_some(machine_identifier),
        golden_vmstate: golden_vmstate.is_file().then_some(golden_vmstate),
    })
}

/// Discovers a local macOS guest image bundle from `MABOX_MACOS_IMAGE_DIR` or
/// `~/.mabox/artifacts/macos`.
#[must_use]
pub fn discover_local_macos_image_bundle() -> Option<MacosGuestImageBundle> {
    if let Some(raw) = env::var_os("MABOX_MACOS_IMAGE_DIR")
        && !raw.is_empty()
        && let Some(bundle) = load_macos_image_bundle(Path::new(&raw))
    {
        return Some(bundle);
    }
    load_macos_image_bundle(&default_local_artifacts_dir().join("macos"))
}

/// Detects installed Xcode versions on a bare-metal macOS host for pool
/// capability reporting (returns an empty list on non-macOS hosts or when only
/// Command Line Tools are installed).
#[must_use]
#[allow(clippy::missing_const_for_fn)]
pub fn detect_host_xcode_versions() -> Vec<String> {
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
    #[cfg(target_os = "macos")]
    {
        let mut versions = std::collections::BTreeSet::new();
        if let Ok(output) = Command::new("xcodebuild")
            .arg("-version")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            && output.status.success()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            if let Some(first_line) = text.lines().next()
                && let Some(ver) = first_line.trim().strip_prefix("Xcode ")
                && !ver.trim().is_empty()
            {
                versions.insert(ver.trim().to_owned());
            }
        }
        if let Ok(entries) = fs::read_dir("/Applications") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if !name_str.starts_with("Xcode") || !name_str.ends_with(".app") {
                    continue;
                }
                let plist = entry.path().join("Contents").join("Info.plist");
                if !plist.is_file() {
                    continue;
                }
                if let Ok(out) = Command::new("defaults")
                    .args(["read"])
                    .arg(&plist)
                    .arg("CFBundleShortVersionString")
                    .stdin(Stdio::null())
                    .stderr(Stdio::null())
                    .output()
                    && out.status.success()
                {
                    let ver = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                    if !ver.is_empty() {
                        versions.insert(ver);
                    }
                }
            }
        }
        versions.into_iter().collect()
    }
}

/// Observational telemetry for the physical host's 2-slot active macOS VM pool.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct MacosSlotStats {
    pub max_active_slots: usize,
    pub active_slots: usize,
    pub evictions_total: u64,
    pub swap_ins_total: u64,
    pub active_sandboxes: Vec<String>,
}

#[derive(Debug, Default)]
struct MacosSlotIoMeta {
    ctl_socket: Option<PathBuf>,
    eviction_vmstate_path: Option<PathBuf>,
    evicted_flag: Option<Arc<AtomicBool>>,
}

#[derive(Debug)]
struct MacosSlotCoordinatorState {
    fsm: mabox_core::fsm::node::VzSlotTableState<SandboxId>,
    io_meta: HashMap<SandboxId, MacosSlotIoMeta>,
}

/// Cross-shard coordinator enforcing Apple's physical 2-VM concurrent macOS
/// guest limit while enabling logical N-sandbox oversubscription via automatic
/// LRU `pause -> saveMachineStateTo -> stop` slot eviction and demand swap-in.
///
/// One [`Arc<MacosVmSlotCoordinator>`] is shared across all 64 worker shards in
/// `mabox-node-agent` so no shard combination can ever exceed 2 simultaneously
/// running macOS VMs on a single physical Mac.
#[derive(Debug)]
pub struct MacosVmSlotCoordinator {
    max_active_slots: usize,
    slot_wait_timeout: Duration,
    state: Mutex<MacosSlotCoordinatorState>,
    changed: Condvar,
}

impl MacosVmSlotCoordinator {
    /// Creates a new coordinator clamped strictly to `1..=2` active macOS VM slots.
    #[must_use]
    pub fn new(max_active_slots: usize) -> Self {
        let clamped = max_active_slots.clamp(1, APPLE_MAX_CONCURRENT_MACOS_VMS);
        Self {
            max_active_slots: clamped,
            slot_wait_timeout: DEFAULT_MACOS_SLOT_WAIT_TIMEOUT,
            state: Mutex::new(MacosSlotCoordinatorState {
                fsm: mabox_core::fsm::node::VzSlotTableState::new(clamped),
                io_meta: HashMap::new(),
            }),
            changed: Condvar::new(),
        }
    }

    /// Configures how long slot acquisition waits when all active macOS VM
    /// slots are simultaneously executing guest commands.
    #[must_use]
    pub const fn with_slot_wait_timeout(mut self, timeout: Duration) -> Self {
        self.slot_wait_timeout = timeout;
        self
    }

    /// Returns the hard-capped physical concurrency ceiling (`1` or `2`).
    #[must_use]
    pub const fn max_active_slots(&self) -> usize {
        self.max_active_slots
    }

    /// Returns a point-in-time snapshot of active slots and swap counters.
    #[must_use]
    pub fn stats(&self) -> MacosSlotStats {
        let Ok(guard) = self.state.lock() else {
            return MacosSlotStats {
                max_active_slots: self.max_active_slots,
                ..MacosSlotStats::default()
            };
        };
        let active_sandboxes: Vec<String> = guard
            .fsm
            .active
            .keys()
            .map(|id| id.as_str().to_owned())
            .collect();
        MacosSlotStats {
            max_active_slots: self.max_active_slots,
            active_slots: guard.fsm.active.len(),
            evictions_total: guard.fsm.evictions_total,
            swap_ins_total: guard.fsm.swap_ins_total,
            active_sandboxes,
        }
    }

    /// Reserves one physical macOS VM slot for `sandbox_id`.
    ///
    /// When all `max_active_slots` (<= 2) are occupied, atomically picks the
    /// least-recently-used idle macOS VM (`in_flight_execs == 0`), freezes its
    /// full hardware state via `pause -> saveMachineStateTo -> stop` over its
    /// control socket, marks it slot-evicted for transparent demand swap-in,
    /// and transfers the freed physical slot to `sandbox_id`.
    ///
    /// Returns the evicted victim [`SandboxId`] if an LRU eviction occurred.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError::Control`] if all active macOS VM slots
    /// remain busy executing commands past `slot_wait_timeout`, or if freezing
    /// the victim VM fails.
    #[allow(clippy::too_many_lines)]
    pub fn reserve_slot(
        &self,
        sandbox_id: &SandboxId,
    ) -> Result<Option<SandboxId>, AppleVzRuntimeError> {
        let deadline = Instant::now() + self.slot_wait_timeout;
        let mut evicted_victim: Option<SandboxId> = None;

        loop {
            let victim_to_evict = {
                let mut guard = self.state.lock().map_err(|_| {
                    AppleVzRuntimeError::Control("macOS VM slot coordinator mutex poisoned".into())
                })?;

                let decision = guard.fsm.reserve_step(sandbox_id.clone());
                mabox_core::invariant!(
                    guard.fsm.check_invariants().is_ok(),
                    "macOS VZ slot coordinator violated physical slot invariants"
                );
                match decision {
                    mabox_core::fsm::node::VzReserveDecision::ReusedExisting => {
                        return Ok(evicted_victim);
                    }
                    mabox_core::fsm::node::VzReserveDecision::AllocatedFreeSlot => {
                        guard.io_meta.entry(sandbox_id.clone()).or_default();
                        return Ok(evicted_victim);
                    }
                    mabox_core::fsm::node::VzReserveDecision::EvictVictim(vid) => {
                        let meta = guard.io_meta.get(&vid);
                        Some((
                            vid,
                            meta.and_then(|m| m.ctl_socket.clone()),
                            meta.and_then(|m| m.eviction_vmstate_path.clone()),
                            meta.and_then(|m| m.evicted_flag.clone()),
                        ))
                    }
                    mabox_core::fsm::node::VzReserveDecision::AllSlotsBusy => {
                        let now = Instant::now();
                        if now >= deadline {
                            return Err(AppleVzRuntimeError::Control(format!(
                                "all {} physical macOS VM slot(s) are actively busy; retry once an exec finishes or scale out to another Mac node",
                                self.max_active_slots
                            )));
                        }
                        let wait_for = (deadline - now).min(Duration::from_millis(250));
                        let _ = self.changed.wait_timeout(guard, wait_for);
                        None
                    }
                }
            };

            let Some((victim_id, ctl_socket, vmstate_path, evicted_flag)) = victim_to_evict else {
                continue;
            };

            let evict_res = (|| -> Result<(), AppleVzRuntimeError> {
                if let Some(ctl) = &ctl_socket
                    && ctl.exists()
                {
                    send_ctl_command(ctl, r#"{"cmd":"pause"}"#)?;
                    if let Some(state_path) = &vmstate_path {
                        if let Some(parent) = state_path.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        let save_cmd = serde_json::json!({
                            "cmd": "save",
                            "state_path": state_path.display().to_string(),
                        })
                        .to_string();
                        if let Err(err) = send_ctl_command(ctl, &save_cmd) {
                            let _ = send_ctl_command(ctl, r#"{"cmd":"resume"}"#);
                            return Err(err);
                        }
                    }
                    if let Err(err) = send_ctl_command(ctl, r#"{"cmd":"stop"}"#) {
                        let _ = send_ctl_command(ctl, r#"{"cmd":"resume"}"#);
                        return Err(err);
                    }
                }
                if let Some(flag) = &evicted_flag {
                    flag.store(true, Ordering::Release);
                }
                Ok(())
            })();

            let mut guard = self.state.lock().map_err(|_| {
                AppleVzRuntimeError::Control("macOS VM slot coordinator mutex poisoned".into())
            })?;
            match evict_res {
                Ok(()) => {
                    guard.io_meta.remove(&victim_id);
                    let claimed = guard
                        .fsm
                        .finish_eviction_and_reserve(&victim_id, sandbox_id.clone());
                    mabox_core::invariant!(
                        guard.fsm.check_invariants().is_ok(),
                        "macOS VZ slot coordinator violated invariants after eviction"
                    );
                    evicted_victim = Some(victim_id);
                    if claimed {
                        guard.io_meta.entry(sandbox_id.clone()).or_default();
                        self.changed.notify_all();
                        return Ok(evicted_victim);
                    }
                    self.changed.notify_all();
                }
                Err(error) => {
                    guard.fsm.finish_eviction(&victim_id, false);
                    mabox_core::invariant!(
                        guard.fsm.check_invariants().is_ok(),
                        "macOS VZ slot coordinator violated invariants after eviction rollback"
                    );
                    self.changed.notify_all();
                    return Err(error);
                }
            }
        }
    }

    /// Commits live control socket & eviction metadata once `mabox-vz-helper`
    /// has finished booting a reserved macOS VM slot.
    pub fn commit_slot(
        &self,
        sandbox_id: &SandboxId,
        ctl_socket: PathBuf,
        eviction_vmstate_path: PathBuf,
        evicted_flag: Arc<AtomicBool>,
        is_swap_in: bool,
    ) {
        if let Ok(mut guard) = self.state.lock() {
            guard.fsm.commit_slot(sandbox_id.clone(), is_swap_in);
            guard.io_meta.insert(
                sandbox_id.clone(),
                MacosSlotIoMeta {
                    ctl_socket: Some(ctl_socket),
                    eviction_vmstate_path: Some(eviction_vmstate_path),
                    evicted_flag: Some(evicted_flag),
                },
            );
            mabox_core::invariant!(
                guard.fsm.check_invariants().is_ok(),
                "macOS VZ slot coordinator violated invariants on commit_slot"
            );
            self.changed.notify_all();
        }
    }

    /// Releases a physical macOS VM slot (called on `destroy`, explicit
    /// pause-eviction, or boot failure rollback).
    pub fn release_slot(&self, sandbox_id: &SandboxId) {
        if let Ok(mut guard) = self.state.lock() {
            let removed = guard.fsm.release_slot(sandbox_id);
            guard.io_meta.remove(sandbox_id);
            if removed {
                self.changed.notify_all();
            }
        }
    }

    /// Pins an active macOS VM slot against LRU eviction for the duration of
    /// one guest VSOCK `exec` / `fs` / `archive` call and refreshes its LRU timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError::Control`] if the sandbox is currently
    /// evicted or being evicted from its physical macOS VM slot.
    pub fn acquire_exec_lease(
        self: &Arc<Self>,
        sandbox_id: &SandboxId,
    ) -> Result<MacosExecLease, AppleVzRuntimeError> {
        let mut guard = self.state.lock().map_err(|_| {
            AppleVzRuntimeError::Control("macOS VM slot coordinator mutex poisoned".into())
        })?;
        guard.fsm.acquire_exec(sandbox_id).map_err(|err| match err {
            mabox_core::fsm::node::VzExecLeaseError::SlotEvicted => {
                AppleVzRuntimeError::Control(format!(
                    "macOS sandbox {sandbox_id} is currently slot-evicted and must swap in before exec"
                ))
            }
            mabox_core::fsm::node::VzExecLeaseError::SlotEvicting => {
                AppleVzRuntimeError::Control(format!(
                    "macOS sandbox {sandbox_id} is being evicted from its physical slot; retry exec"
                ))
            }
        })?;
        mabox_core::invariant!(
            guard.fsm.check_invariants().is_ok(),
            "macOS VZ slot coordinator violated invariants on acquire_exec"
        );
        Ok(MacosExecLease {
            coordinator: Arc::clone(self),
            sandbox_id: sandbox_id.clone(),
        })
    }
}

/// RAII pin held inside [`VzExecHandle`] while a guest command runs against an
/// active macOS VM slot so another shard cannot evict it mid-command.
#[derive(Debug)]
pub struct MacosExecLease {
    coordinator: Arc<MacosVmSlotCoordinator>,
    sandbox_id: SandboxId,
}

impl Clone for MacosExecLease {
    fn clone(&self) -> Self {
        if let Ok(mut guard) = self.coordinator.state.lock() {
            guard.fsm.clone_exec(&self.sandbox_id);
        }
        Self {
            coordinator: Arc::clone(&self.coordinator),
            sandbox_id: self.sandbox_id.clone(),
        }
    }
}

impl Drop for MacosExecLease {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.coordinator.state.lock()
            && guard.fsm.release_exec(&self.sandbox_id)
        {
            self.coordinator.changed.notify_all();
        }
    }
}

/// Observational macOS `Virtualization.framework` capability report.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AppleVzCapabilities {
    /// Whether this host runs macOS with hardware hypervisor support.
    pub supported: bool,
    /// Whether macOS 14+ ARM64 hardware VM state save/restore is supported.
    pub save_restore_supported: bool,
    /// Whether `mabox-vz-helper` is present or can be compiled with `swiftc` + `codesign`.
    pub helper_ready: bool,
    /// Whether both Linux kernel and rootfs artifacts exist for local VZ boot.
    pub artifacts_ready: bool,
    /// True when `AppleVzRuntime` can launch Linux or macOS VMs immediately.
    pub available: bool,
    /// Resolved kernel image path, if discovered.
    pub kernel_path: Option<PathBuf>,
    /// Resolved default rootfs ext4 path, if discovered.
    pub rootfs_path: Option<PathBuf>,
    /// Whether this Apple Silicon host supports native macOS Guest VMs (`VZMacOSBootLoader`).
    #[serde(default)]
    pub macos_guest_supported: bool,
    /// Hard Apple Silicon concurrent macOS Guest VM limit (`2` on Apple Silicon macOS).
    #[serde(default)]
    pub max_concurrent_macos_vms: u8,
    /// Discovered local macOS guest image bundle directory (`disk.img`, `aux.img`, `hardware-model.bin`).
    #[serde(default)]
    pub macos_image_dir: Option<PathBuf>,
    /// True when macOS Guest VMs can launch immediately on this host.
    #[serde(default)]
    pub macos_guest_available: bool,
    /// Detected Xcode versions installed on this bare-metal macOS host.
    #[serde(default)]
    pub xcode_versions: Vec<String>,
    /// Human-readable status or setup guidance.
    pub detail: Option<String>,
}

/// Resolves the default `~/.mabox/artifacts` directory when available.
#[must_use]
pub fn default_local_artifacts_dir() -> PathBuf {
    if let Some(dir) = env::var_os("MABOX_ARTIFACTS_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    if let Some(home) = env::var_os("HOME").or_else(|| env::var_os("USERPROFILE"))
        && !home.is_empty()
    {
        return PathBuf::from(home).join(".mabox").join("artifacts");
    }
    env::temp_dir().join("mabox").join("artifacts")
}

/// Discovers a local Linux kernel image for native microVM runtimes from
/// `MABOX_KERNEL_IMAGE` or `~/.mabox/artifacts/{vmlinux,Image}`.
#[must_use]
pub fn discover_local_kernel_image() -> Option<PathBuf> {
    if let Some(raw) = env::var_os("MABOX_KERNEL_IMAGE")
        && !raw.is_empty()
    {
        let path = PathBuf::from(raw);
        if path.is_file() {
            return Some(path);
        }
    }
    let dir = default_local_artifacts_dir();
    for candidate in ["vmlinux", "Image", "vmlinuz"] {
        let path = dir.join(candidate);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

/// Discovers a local Linux ext4 rootfs image from `MABOX_ROOTFS_IMAGE`,
/// `MABOX_ARTIFACT_ROOTFS`, or `~/.mabox/artifacts/rootfs.ext4`.
#[must_use]
pub fn discover_local_rootfs_image() -> Option<PathBuf> {
    for var in ["MABOX_ROOTFS_IMAGE", "MABOX_ARTIFACT_ROOTFS"] {
        if let Some(raw) = env::var_os(var)
            && !raw.is_empty()
        {
            let path = PathBuf::from(raw);
            if path.is_file() {
                return Some(path);
            }
        }
    }
    let candidate = default_local_artifacts_dir().join("rootfs.ext4");
    candidate.is_file().then_some(candidate)
}

/// Probes whether macOS Apple `Virtualization.framework` is ready on this host.
#[must_use]
pub fn probe_apple_vz_capabilities() -> AppleVzCapabilities {
    #[cfg(not(target_os = "macos"))]
    {
        AppleVzCapabilities {
            supported: false,
            save_restore_supported: false,
            helper_ready: false,
            artifacts_ready: false,
            available: false,
            kernel_path: None,
            rootfs_path: None,
            macos_guest_supported: false,
            max_concurrent_macos_vms: 0,
            macos_image_dir: None,
            macos_guest_available: false,
            xcode_versions: Vec::new(),
            detail: Some("Apple Virtualization.framework is only available on macOS".to_owned()),
        }
    }

    #[cfg(target_os = "macos")]
    {
        let hv_supported = Command::new("sysctl")
            .args(["-n", "kern.hv_support"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| {
                String::from_utf8_lossy(&out.stdout)
                    .trim()
                    .parse::<u8>()
                    .ok()
            })
            == Some(1);

        let save_restore_supported = hv_supported && cfg!(target_arch = "aarch64");
        let macos_guest_supported = hv_supported && cfg!(target_arch = "aarch64");
        let max_concurrent_macos_vms = if macos_guest_supported {
            u8::try_from(APPLE_MAX_CONCURRENT_MACOS_VMS).unwrap_or(2)
        } else {
            0
        };
        let helper_override = env::var_os("MABOX_VZ_HELPER_BIN")
            .map(PathBuf::from)
            .filter(|path| path.is_file());
        let has_toolchain =
            Path::new("/usr/bin/swiftc").is_file() && Path::new("/usr/bin/codesign").is_file();
        let helper_ready = helper_override.is_some() || has_toolchain;

        let kernel_path = discover_local_kernel_image();
        let rootfs_path = discover_local_rootfs_image();
        let artifacts_ready = kernel_path.is_some() && rootfs_path.is_some();
        let macos_bundle = discover_local_macos_image_bundle();
        let macos_image_dir = macos_bundle.as_ref().map(|b| b.dir.clone());
        let macos_guest_available = macos_guest_supported && helper_ready && macos_bundle.is_some();
        let xcode_versions = detect_host_xcode_versions();
        let available = hv_supported && helper_ready && (artifacts_ready || macos_guest_available);

        let detail = if !hv_supported {
            Some("macOS Hypervisor support (kern.hv_support=1) is unavailable".to_owned())
        } else if !helper_ready {
            Some(
                "install Xcode Command Line Tools (swiftc + codesign) or set MABOX_VZ_HELPER_BIN"
                    .to_owned(),
            )
        } else if !artifacts_ready && !macos_guest_available {
            Some(format!(
                "Virtualization.framework ready; run `mabox init` (or scripts/build-local-vm-artifacts.sh) to install kernel & rootfs under {}",
                default_local_artifacts_dir().display()
            ))
        } else {
            Some(format!(
                "Apple Virtualization.framework ready (save/restore={save_restore_supported}, macos_guest={macos_guest_available}, max_macos_vms={max_concurrent_macos_vms})"
            ))
        };

        AppleVzCapabilities {
            supported: hv_supported,
            save_restore_supported,
            helper_ready,
            artifacts_ready,
            available,
            kernel_path,
            rootfs_path,
            macos_guest_supported,
            max_concurrent_macos_vms,
            macos_image_dir,
            macos_guest_available,
            xcode_versions,
            detail,
        }
    }
}

/// Configuration for [`AppleVzRuntime`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug)]
pub struct AppleVzRuntimeConfig {
    /// Root directory for sandbox disks, staging mounts, and checkpoints.
    pub work_dir: PathBuf,
    /// Optional path to a prebuilt `mabox-vz-helper` binary. When `None`, the
    /// runtime automatically compiles and ad-hoc signs the embedded Swift
    /// helper under `<work_dir>/bin/`.
    pub helper_bin: Option<PathBuf>,
    /// Path to the Linux kernel image (`vmlinux` / ARM64 `Image`).
    pub kernel_image: PathBuf,
    /// Optional initial ramdisk (`initrd`) image.
    pub initrd_image: Option<PathBuf>,
    /// Default ext4 rootfs image used when `SandboxSpec::image_ref` does not
    /// point to an existing local `.ext4`/`.img` file.
    pub default_rootfs_image: PathBuf,
    /// Linux kernel command line.
    pub boot_args: String,
    /// Startup / guest-agent readiness timeout.
    pub startup_timeout: Duration,
    /// `LocalFS` [`LayerStore`] used for `CoW` checkpoints and CAS manifests.
    pub storage: LayerStore,
    /// Automatically restore fresh sandboxes from a cached hardware golden
    /// snapshot (`vmstate.vz` + APFS `clonefile` rootfs) on macOS 14+ ARM64.
    pub golden_snapshots: bool,
    /// Stop the `mabox-vz-helper` VM process immediately after saving a
    /// hardware snapshot on `pause`, freeing 100% of host RAM & FDs until
    /// `resume` transparently restores it.
    pub evict_on_pause: bool,
    /// Minimum guest RAM floor (MiB) during progressive `virtio-balloon` reclaim.
    pub min_balloon_mib: u64,
    /// Step size (MiB) reclaimed per VM on each pressure-reclaim cycle.
    pub balloon_step_mib: u64,
    /// Workload trimming profile catalog shared with cloud [`crate::FirecrackerRuntime`].
    pub profiles: ProfileCatalog,
    /// Attach macOS Rosetta 2 (`VZLinuxRosettaDirectoryShare`) on Apple Silicon
    /// hosts where Rosetta is installed so Linux `x86_64` binaries run inside
    /// ARM64 microVMs (`MABOX_VZ_ROSETTA=1`).
    pub enable_rosetta: bool,
    /// Optional default macOS guest image bundle directory (`disk.img`,
    /// `aux.img`, `hardware-model.bin`) used when launching `macos://` sandboxes.
    pub macos_image_dir: Option<PathBuf>,
    /// Shared cross-shard 2-slot active macOS VM coordinator enforcing Apple's
    /// physical concurrency ceiling with automatic LRU `saveMachineStateTo`
    /// eviction and demand swap-in.
    pub macos_slot_coordinator: Arc<MacosVmSlotCoordinator>,
    /// Optional persistent host warm-cache directory (`MABOX_VZ_WARM_CACHE_DIR`)
    /// exposed to VMs as a read-write `VirtioFS` share (`tag = "mabox_cache"`)
    /// for shared `DerivedData` / `SourcePackages` / Cargo build caches.
    pub warm_cache_dir: Option<PathBuf>,
    /// Optional secret values resolved locally by secret name (tests / local dev).
    pub secret_overrides: BTreeMap<String, String>,
    /// Extra upstream CA PEM trusted by `mabox-proxy` (tests).
    pub proxy_extra_upstream_ca_pem: Option<String>,
    /// Optional DNS overrides for `mabox-proxy` (tests).
    pub proxy_dns_overrides: BTreeMap<String, std::net::IpAddr>,
}

impl AppleVzRuntimeConfig {
    /// Creates a new configuration rooted at `work_dir` backed by a high-speed
    /// `LocalFS` [`LayerStore`] (`<work_dir>/storage`).
    #[must_use]
    pub fn new(
        work_dir: impl Into<PathBuf>,
        kernel_image: impl Into<PathBuf>,
        default_rootfs_image: impl Into<PathBuf>,
    ) -> Self {
        let work_dir = work_dir.into();
        let storage = LayerStore::open_local_fs_with_config(
            work_dir.join("storage"),
            crate::layer_store_config_from_env(),
        );
        let helper_bin = env::var_os("MABOX_VZ_HELPER_BIN")
            .map(PathBuf::from)
            .filter(|path| path.is_file());
        let kernel_image = kernel_image.into();
        let initrd_image = env::var_os("MABOX_INITRD_IMAGE")
            .map(PathBuf::from)
            .filter(|path| path.is_file())
            .or_else(|| discover_sibling_initrd(&kernel_image));
        let boot_args = env::var("MABOX_VZ_BOOT_ARGS")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_VZ_BOOT_ARGS.to_owned());
        let arm64_macos = cfg!(all(target_os = "macos", target_arch = "aarch64"));
        let golden_snapshots = parse_env_bool("MABOX_VZ_GOLDEN_SNAPSHOTS", arm64_macos);
        let evict_on_pause = parse_env_bool("MABOX_EVICT_ON_PAUSE", arm64_macos);
        let enable_rosetta = parse_env_bool("MABOX_VZ_ROSETTA", false);
        let profiles = ProfileCatalog::from_env().unwrap_or_else(|_| ProfileCatalog::builtin());
        let macos_image_dir = discover_local_macos_image_bundle().map(|b| b.dir);
        let max_macos_slots = env::var("MABOX_MACOS_MAX_ACTIVE_VMS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(APPLE_MAX_CONCURRENT_MACOS_VMS);
        let macos_slot_coordinator = Arc::new(MacosVmSlotCoordinator::new(max_macos_slots));
        let warm_cache_dir = env::var_os("MABOX_VZ_WARM_CACHE_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Self {
            work_dir,
            helper_bin,
            kernel_image,
            initrd_image,
            default_rootfs_image: default_rootfs_image.into(),
            boot_args,
            startup_timeout: Duration::from_secs(20),
            storage,
            golden_snapshots,
            evict_on_pause,
            min_balloon_mib: 64,
            balloon_step_mib: 64,
            profiles,
            enable_rosetta,
            macos_image_dir,
            macos_slot_coordinator,
            warm_cache_dir,
            secret_overrides: BTreeMap::new(),
            proxy_extra_upstream_ca_pem: None,
            proxy_dns_overrides: BTreeMap::new(),
        }
    }
}

fn discover_sibling_initrd(kernel_image: &Path) -> Option<PathBuf> {
    kernel_image.parent().and_then(|dir| {
        ["initramfs.img", "initrd.img", "initramfs.cpio.gz"]
            .into_iter()
            .map(|name| dir.join(name))
            .find(|path| path.is_file())
    })
}

fn parse_env_bool(name: &str, default: bool) -> bool {
    match env::var(name).ok().as_deref().map(str::trim) {
        Some("1" | "true" | "TRUE" | "yes" | "YES") => true,
        Some("0" | "false" | "FALSE" | "no" | "NO") => false,
        _ => default,
    }
}

/// Errors returned by [`AppleVzRuntime`].
#[derive(Debug)]
pub enum AppleVzRuntimeError {
    Io(io::Error),
    Storage(StorageError),
    GuestAgent(GuestAgentError),
    Proxy(ProxyError),
    HelperBuild(String),
    Control(String),
    Policy(String),
    NotFound(SandboxId),
    AlreadyExists(SandboxId),
    CheckpointNotFound(String),
    Unsupported(String),
}

impl fmt::Display for AppleVzRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "apple-vz I/O error: {error}"),
            Self::Storage(error) => write!(formatter, "apple-vz storage error: {error}"),
            Self::GuestAgent(error) => write!(formatter, "apple-vz guest-agent error: {error}"),
            Self::Proxy(error) => write!(formatter, "apple-vz egress proxy error: {error}"),
            Self::HelperBuild(msg) => write!(formatter, "apple-vz helper build failed: {msg}"),
            Self::Control(msg) => write!(formatter, "apple-vz control error: {msg}"),
            Self::Policy(msg) => write!(formatter, "apple-vz policy error: {msg}"),
            Self::NotFound(id) => write!(formatter, "apple-vz sandbox {id} was not found"),
            Self::AlreadyExists(id) => write!(formatter, "apple-vz sandbox {id} already exists"),
            Self::CheckpointNotFound(id) => {
                write!(formatter, "apple-vz checkpoint {id} was not found")
            }
            Self::Unsupported(msg) => write!(formatter, "apple-vz unsupported: {msg}"),
        }
    }
}

impl std::error::Error for AppleVzRuntimeError {}

impl From<io::Error> for AppleVzRuntimeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<StorageError> for AppleVzRuntimeError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl From<GuestAgentError> for AppleVzRuntimeError {
    fn from(error: GuestAgentError) -> Self {
        Self::GuestAgent(error)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct VzShareConfig {
    tag: String,
    host_path: String,
    read_only: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct VzExtraDiskConfig {
    path: String,
    read_only: bool,
    #[serde(default)]
    sync_full: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct VzSnapshottedDisk {
    file_name: String,
    mount_path: String,
    #[serde(default)]
    read_only: bool,
    #[serde(default)]
    sync_full: bool,
}

#[derive(Clone, Debug)]
struct VzAttachedVolumeDisk {
    host_path: PathBuf,
    mount_path: String,
    read_only: bool,
    sync_full: bool,
}

#[derive(Clone, Debug)]
struct VzBlockMount {
    block_idx: usize,
    mount_path: String,
    read_only: bool,
    is_persistent_volume: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct VzHelperConfig {
    #[serde(default)]
    guest_os: VzGuestOs,
    #[serde(skip_serializing_if = "Option::is_none")]
    kernel_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    initrd_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    boot_args: Option<String>,
    rootfs_path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    extra_disks: Vec<VzExtraDiskConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hardware_model_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auxiliary_storage_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_height: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_ppi: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enable_keyboard_mouse: Option<bool>,
    console_log_path: String,
    ctl_socket_path: String,
    vsock_socket_path: String,
    proxy_vsock_port: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    mesh_vsock_port: Option<u32>,
    vcpu_count: u8,
    memory_mib: u32,
    machine_identifier_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    restore_state_path: Option<String>,
    shares: Vec<VzShareConfig>,
    enable_nat: bool,
    enable_rosetta: bool,
}

#[derive(Clone, Debug)]
enum VzGuestBootMode {
    Linux,
    MacOs {
        hardware_model_path: PathBuf,
        auxiliary_storage_path: PathBuf,
        eviction_vmstate_path: PathBuf,
    },
}

fn default_host_arch() -> String {
    env::consts::ARCH.to_owned()
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Serialize, Deserialize)]
struct VzCheckpointMetadata {
    spec: PersistedVzSpec,
    policy: SandboxPolicy,
    #[serde(default)]
    guest_os: VzGuestOs,
    has_vmstate: bool,
    #[serde(default)]
    has_data_disk: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    volume_disks: Vec<VzSnapshottedDisk>,
    #[serde(default)]
    has_placeholder_vdb: bool,
    #[serde(default)]
    has_auxiliary_storage: bool,
    #[serde(default)]
    hardware_model_path: Option<String>,
    host_shares: Vec<VzShareConfig>,
    #[serde(default = "default_host_arch")]
    arch: String,
    #[serde(default)]
    kernel_fingerprint: String,
    #[serde(
        default,
        skip_serializing_if = "mabox_core::CheckpointKind::is_full_memory_and_disk"
    )]
    snapshot_kind: mabox_core::CheckpointKind,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    metadata: std::collections::BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
struct EffectiveVzSettings {
    kernel_image: PathBuf,
    initrd_image: Option<PathBuf>,
    rootfs_override: Option<PathBuf>,
    boot_args: String,
    evict_on_pause: bool,
    initial_balloon_target_mib: Option<u64>,
    golden_snapshot: Option<GoldenSnapshotRef>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedVzSpec {
    image_ref: String,
    vcpu_count: u8,
    memory_mib: u32,
}

#[derive(Debug, Deserialize)]
struct VzCtlReply {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
}

/// Lock-free exec handle bound to a running `AppleVzRuntime` microVM's
/// persistent Virtio-VSOCK connection pool so concurrent `exec` calls execute
/// in parallel without holding the runtime mutex.
#[derive(Clone, Debug)]
pub struct VzExecHandle {
    guest_agent: GuestAgentClient,
    proxy_env: BTreeMap<String, String>,
    template_env: BTreeMap<String, String>,
    template_workdir: Option<String>,
    macos_lease: Option<MacosExecLease>,
}

impl VzExecHandle {
    /// Returns `true` when this exec handle can be safely cached in the worker's
    /// lock-free fast-handle table (Linux guests have no physical macOS slot lease
    /// that must be released between commands).
    #[must_use]
    pub const fn is_cacheable(&self) -> bool {
        self.macos_lease.is_none()
    }

    /// Executes one command directly over Virtio-VSOCK port 1024 using the
    /// sandbox's persistent keep-alive connection pool.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError::GuestAgent`] on vsock/protocol failure.
    pub fn exec(&self, request: &ExecRequest) -> Result<GuestExecResult, AppleVzRuntimeError> {
        let mut noop = |_: GuestOutputStream, _: &[u8]| {};
        self.exec_streaming(request, None, &mut noop)
    }

    /// Executes one command over Virtio-VSOCK, forwarding live stdout/stderr chunks.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError::GuestAgent`] on vsock/protocol failure.
    pub fn exec_streaming(
        &self,
        request: &ExecRequest,
        exec_id: Option<&str>,
        on_chunk: &mut dyn FnMut(GuestOutputStream, &[u8]),
    ) -> Result<GuestExecResult, AppleVzRuntimeError> {
        let mut env_map = self.template_env.clone();
        for (k, v) in &self.proxy_env {
            env_map.insert(k.clone(), v.clone());
        }
        for (k, v) in &request.env {
            env_map.insert(k.clone(), v.clone());
        }
        let cwd = request
            .cwd
            .clone()
            .or_else(|| self.template_workdir.clone());
        self.guest_agent
            .exec_streaming(
                request.request_id,
                &request.program,
                request.args.clone(),
                cwd,
                env_map,
                request.timeout_ms,
                exec_id.map(ToOwned::to_owned),
                on_chunk,
            )
            .map_err(AppleVzRuntimeError::GuestAgent)
    }

    /// Sends a POSIX signal to a running guest exec process group.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError::GuestAgent`] on vsock/protocol failure.
    pub fn signal_exec(
        &self,
        request_id: u64,
        target_request_id: Option<u64>,
        exec_id: Option<&str>,
        signal: ExecSignal,
    ) -> Result<GuestExecSignalResult, AppleVzRuntimeError> {
        self.guest_agent
            .signal_exec(
                request_id,
                target_request_id,
                exec_id.map(ToOwned::to_owned),
                signal,
            )
            .map_err(AppleVzRuntimeError::GuestAgent)
    }

    /// Lists active guest exec processes tracked by `mabox-guest-agent`.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError::GuestAgent`] on vsock/protocol failure.
    pub fn list_processes(
        &self,
        request_id: u64,
    ) -> Result<Vec<ActiveExecProcess>, AppleVzRuntimeError> {
        self.guest_agent
            .list_processes(request_id)
            .map_err(AppleVzRuntimeError::GuestAgent)
    }

    /// Reads file contents directly from the guest agent without spawning a shell.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError::GuestAgent`] on vsock/protocol failure.
    pub fn read_file(
        &self,
        request_id: u64,
        path: &str,
        max_bytes: Option<u64>,
    ) -> Result<GuestFileData, AppleVzRuntimeError> {
        self.guest_agent
            .read_file(request_id, path, max_bytes)
            .map_err(AppleVzRuntimeError::GuestAgent)
    }

    /// Writes binary bytes directly to a guest file without spawning a shell.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError::GuestAgent`] on vsock/protocol failure.
    pub fn write_file(
        &self,
        request_id: u64,
        path: &str,
        data: Vec<u8>,
        mode: Option<u32>,
        create_parents: bool,
    ) -> Result<u64, AppleVzRuntimeError> {
        self.guest_agent
            .write_file(request_id, path, data, mode, create_parents)
            .map_err(AppleVzRuntimeError::GuestAgent)
    }

    /// Queries metadata for a path inside the guest filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError::GuestAgent`] on vsock/protocol failure.
    pub fn stat_path(
        &self,
        request_id: u64,
        path: &str,
    ) -> Result<GuestPathStat, AppleVzRuntimeError> {
        self.guest_agent
            .stat_path(request_id, path)
            .map_err(AppleVzRuntimeError::GuestAgent)
    }

    /// Lists directory entries inside the guest filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError::GuestAgent`] on vsock/protocol failure.
    pub fn list_dir(
        &self,
        request_id: u64,
        path: &str,
    ) -> Result<Vec<GuestDirEntry>, AppleVzRuntimeError> {
        self.guest_agent
            .list_dir(request_id, path)
            .map_err(AppleVzRuntimeError::GuestAgent)
    }

    /// Streams a tar archive of a guest path directly from `mabox-guest-agent`.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError::GuestAgent`] on vsock/protocol/archive failure.
    pub fn archive_download(
        &self,
        request_id: u64,
        path: &str,
        max_bytes: Option<u64>,
        on_chunk: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<GuestArchiveStats, AppleVzRuntimeError> {
        self.guest_agent
            .archive_download(request_id, path, max_bytes, on_chunk)
            .map_err(AppleVzRuntimeError::GuestAgent)
    }

    /// Streams a tar archive upload into `dest_dir` inside the guest.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError::GuestAgent`] on vsock/protocol/archive failure.
    pub fn archive_upload(
        &self,
        request_id: u64,
        dest_dir: &str,
        create_parents: bool,
        max_bytes: Option<u64>,
        reader: &mut dyn io::Read,
    ) -> Result<GuestArchiveStats, AppleVzRuntimeError> {
        self.guest_agent
            .archive_upload(request_id, dest_dir, create_parents, max_bytes, reader)
            .map_err(AppleVzRuntimeError::GuestAgent)
    }
}

#[derive(Debug)]
struct SharedPosixSandboxLease {
    sandbox_id: String,
    manager: Arc<crate::shared_posix::SharedPosixVolumeManager>,
}

impl Drop for SharedPosixSandboxLease {
    fn drop(&mut self) {
        self.manager.release_sandbox(&self.sandbox_id);
    }
}

#[derive(Debug)]
struct ManagedVzSandbox {
    child: Child,
    /// Parent write-end of the piped `stdin` passed to `mabox-vz-helper`.
    /// Kept open for the exact lifetime of the managed VM so that any parent
    /// exit, panic, crash, or `SIGKILL` immediately delivers EOF to the helper.
    parent_stdin: Option<ChildStdin>,
    guest_os: VzGuestOs,
    sandbox_dir: PathBuf,
    sock_dir: PathBuf,
    ctl_socket: PathBuf,
    guest_agent: GuestAgentClient,
    rootfs_path: PathBuf,
    data_disk_path: Option<PathBuf>,
    volume_disks: Vec<VzAttachedVolumeDisk>,
    has_placeholder_vdb: bool,
    machine_id_path: PathBuf,
    hardware_model_path: Option<PathBuf>,
    auxiliary_storage_path: Option<PathBuf>,
    eviction_vmstate_path: Option<PathBuf>,
    slot_evicted: Arc<AtomicBool>,
    spec: SandboxSpec,
    policy: SandboxPolicy,
    host_shares: Vec<VzShareConfig>,
    proxy_handle: Option<ProxyServerHandle>,
    proxy_env: BTreeMap<String, String>,
    balloon_target_mib: u64,
    /// Authoritative pure Sans-I/O execution & egress-fencing phase
    /// (`mabox_core::fsm::node::RuntimeInstanceLifecycleFsm`).
    lifecycle: mabox_core::fsm::node::RuntimeInstancePhase,
    _shared_posix_lease: Option<SharedPosixSandboxLease>,
}

#[derive(Clone, Debug)]
struct EvictedVzSandbox {
    checkpoint_id: String,
    policy: SandboxPolicy,
    sandbox_dir: PathBuf,
}

/// Native macOS Apple `Virtualization.framework` microVM runtime implementing
/// [`RuntimeControl`].
#[derive(Debug)]
pub struct AppleVzRuntime {
    config: AppleVzRuntimeConfig,
    resolved_helper_bin: Option<PathBuf>,
    sandboxes: HashMap<SandboxId, ManagedVzSandbox>,
    evicted: HashMap<SandboxId, EvictedVzSandbox>,
    last_telemetry: HashMap<SandboxId, SandboxTelemetrySnapshot>,
    secret_resolver: crate::secret_resolver::SecretResolver,
    shared_posix_volumes: Arc<crate::shared_posix::SharedPosixVolumeManager>,
}

impl AppleVzRuntime {
    /// Creates a new Apple Virtualization.framework runtime.
    #[must_use]
    pub fn new(config: AppleVzRuntimeConfig) -> Self {
        let shared_posix_volumes = crate::shared_posix::SharedPosixVolumeManager::shared_for_root(
            config.work_dir.join("shared-posix"),
            "vz-node",
        );
        Self {
            config,
            resolved_helper_bin: None,
            sandboxes: HashMap::new(),
            evicted: HashMap::new(),
            last_telemetry: HashMap::new(),
            secret_resolver: crate::secret_resolver::SecretResolver::from_env(),
            shared_posix_volumes,
        }
    }

    /// Returns the local directory storing persistent `MountKind::Volume` disk
    /// images for this Apple VZ runtime (`MABOX_VOLUMES_DIR` or `<work_dir>/volumes`).
    #[must_use]
    pub fn volumes_root(&self) -> PathBuf {
        crate::storage_mounts::resolve_volumes_root_with_fallback(
            &self.config.work_dir.join("volumes"),
        )
    }

    /// Removes a deleted co-located `SharedPosix` workspace or persistent block
    /// volume backing disk image on this host.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError::Policy`] if active sandboxes remain
    /// attached or on invalid tenant/volume identifiers or I/O failure.
    pub fn remove_volume(
        &self,
        tenant: &str,
        volume_id: &str,
    ) -> Result<bool, AppleVzRuntimeError> {
        let removed_shared = self
            .shared_posix_volumes
            .delete_volume(tenant, volume_id)
            .map_err(AppleVzRuntimeError::Policy)?;
        let removed_block = crate::storage_mounts::remove_persistent_volume_image_at_root(
            &self.volumes_root(),
            tenant,
            volume_id,
        )
        .map_err(AppleVzRuntimeError::Policy)?;
        Ok(removed_shared || removed_block)
    }

    /// Executes a live `CoW` fork of an active co-located `SharedPosix` workspace.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError::Policy`] on validation or fork failure.
    pub fn fork_volume(
        &self,
        tenant: &str,
        source_volume_id: &str,
        target_volume_id: &str,
        size_mib: u64,
    ) -> Result<crate::shared_posix::SharedPosixForkReport, AppleVzRuntimeError> {
        self.shared_posix_volumes
            .fork_volume_live(tenant, source_volume_id, target_volume_id, size_mib)
            .map_err(AppleVzRuntimeError::Policy)
    }

    /// Clones a persistent volume's backing disk image via O(1) APFS `clonefile`.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError::Policy`] on invalid identifiers or I/O failure.
    pub fn clone_volume(
        &self,
        tenant: &str,
        src_volume_id: &str,
        dst_volume_id: &str,
    ) -> Result<PathBuf, AppleVzRuntimeError> {
        crate::storage_mounts::clone_persistent_volume_image(
            &self.volumes_root(),
            tenant,
            src_volume_id,
            dst_volume_id,
        )
        .map_err(AppleVzRuntimeError::Policy)
    }

    /// Queries the supervised OCI service process status and tail logs from a
    /// running Apple VZ microVM.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError`] when the sandbox is missing or the vsock RPC fails.
    pub fn get_service_process_status(
        &self,
        id: &SandboxId,
        tail_log_bytes: u32,
    ) -> Result<mabox_protocol::ServiceProcessStatus, AppleVzRuntimeError> {
        let sandbox = self
            .sandboxes
            .get(id)
            .ok_or_else(|| AppleVzRuntimeError::NotFound(id.clone()))?;
        sandbox
            .guest_agent
            .get_service_process_status(0, Some(tail_log_bytes as usize))
            .map_err(AppleVzRuntimeError::GuestAgent)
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

    /// Returns a reference to the backing `LocalFS` [`LayerStore`].
    #[must_use]
    pub const fn storage(&self) -> &LayerStore {
        &self.config.storage
    }

    /// Takes and clears the most recent lifecycle metering telemetry for `id`.
    pub fn take_last_telemetry(&mut self, id: &SandboxId) -> Option<SandboxTelemetrySnapshot> {
        self.last_telemetry.remove(id)
    }

    /// Returns live stats for this bare-metal host's shared 2-slot active
    /// macOS VM pool (active slots, total LRU evictions, and demand swap-ins).
    #[must_use]
    pub fn macos_slot_stats(&self) -> MacosSlotStats {
        self.config.macos_slot_coordinator.stats()
    }

    /// Returns the host-side `v.sock` Virtio-VSOCK Unix domain socket path for
    /// a currently running Apple VZ microVM sandbox.
    #[must_use]
    pub fn sandbox_vsock_path(&self, id: &SandboxId) -> Option<PathBuf> {
        let slot = self.sandboxes.get(id)?;
        let sock = slot.sock_dir.join("v.sock");
        sock.exists().then_some(sock)
    }

    /// Ensures a macOS guest sandbox that was transparently LRU-evicted from
    /// its physical 2-VM slot is swapped back into a physical slot via
    /// `restoreMachineStateFrom` before executing guest RPCs.
    ///
    /// Returns `Ok(true)` if a demand swap-in occurred, `Ok(false)` if the
    /// sandbox was already resident (or is a Linux microVM).
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError`] if acquiring a physical macOS slot or
    /// restoring the VM fails.
    pub fn ensure_slot_resident(&mut self, id: &SandboxId) -> Result<bool, AppleVzRuntimeError> {
        self.ensure_slot_resident_inner(id, false)
    }

    #[allow(clippy::too_many_lines)]
    // Live macOS Apple Virtualization.framework slot swap-in hardware shell; verified on Apple Silicon.
    #[cfg_attr(mutants, mutants::skip)]
    fn ensure_slot_resident_inner(
        &mut self,
        id: &SandboxId,
        allow_paused: bool,
    ) -> Result<bool, AppleVzRuntimeError> {
        let (hardware_model_path, auxiliary_storage_path, eviction_vmstate_path, settings) = {
            let Some(sandbox) = self.sandboxes.get(id) else {
                return Ok(false);
            };
            let needs_swap_in = sandbox.guest_os == VzGuestOs::MacOs
                && (allow_paused || !sandbox.lifecycle.is_paused())
                && sandbox.slot_evicted.load(Ordering::Acquire);
            if !needs_swap_in {
                return Ok(false);
            }
            let hardware_model_path = sandbox.hardware_model_path.clone().ok_or_else(|| {
                AppleVzRuntimeError::Control(format!(
                    "macOS sandbox {id} missing hardware_model_path for slot swap-in"
                ))
            })?;
            let auxiliary_storage_path =
                sandbox.auxiliary_storage_path.clone().ok_or_else(|| {
                    AppleVzRuntimeError::Control(format!(
                        "macOS sandbox {id} missing auxiliary_storage_path for slot swap-in"
                    ))
                })?;
            let eviction_vmstate_path = sandbox
                .eviction_vmstate_path
                .clone()
                .unwrap_or_else(|| sandbox.sandbox_dir.join("slot-evict.vz"));
            let settings = self.resolve_vz_settings(&sandbox.policy, &sandbox.spec);
            (
                hardware_model_path,
                auxiliary_storage_path,
                eviction_vmstate_path,
                settings,
            )
        };

        // Reserve the physical macOS slot BEFORE removing `id` from `self.sandboxes`
        // so a busy-slot timeout never drops the sandbox record.
        self.config.macos_slot_coordinator.reserve_slot(id)?;

        let Some(mut old) = self.sandboxes.remove(id) else {
            self.config.macos_slot_coordinator.release_slot(id);
            return Err(AppleVzRuntimeError::NotFound(id.clone()));
        };
        stop_managed_vm(&mut old);

        let restore_state = eviction_vmstate_path
            .is_file()
            .then_some(eviction_vmstate_path.as_path());
        let guest_boot = VzGuestBootMode::MacOs {
            hardware_model_path,
            auxiliary_storage_path,
            eviction_vmstate_path: eviction_vmstate_path.clone(),
        };
        let booted = match self.boot_vm_instance_with_guest(
            id,
            &old.spec,
            &old.policy,
            &settings,
            old.sandbox_dir.clone(),
            old.rootfs_path.clone(),
            old.machine_id_path.clone(),
            restore_state,
            Some(old.host_shares.clone()),
            old.data_disk_path.clone(),
            old.volume_disks.clone(),
            true,
            false,
            &guest_boot,
        ) {
            Ok(managed) => Ok(managed),
            Err(_) if restore_state.is_some() => {
                // Fall back to clean cold boot of the preserved APFS macOS disk
                // if hardware state restore is rejected after a host macOS update.
                let _ = fs::remove_file(&eviction_vmstate_path);
                self.boot_vm_instance_with_guest(
                    id,
                    &old.spec,
                    &old.policy,
                    &settings,
                    old.sandbox_dir.clone(),
                    old.rootfs_path.clone(),
                    old.machine_id_path.clone(),
                    None,
                    Some(old.host_shares.clone()),
                    old.data_disk_path.clone(),
                    old.volume_disks.clone(),
                    false,
                    false,
                    &guest_boot,
                )
            }
            Err(error) => Err(error),
        };

        match booted {
            Ok(managed) => {
                self.config.macos_slot_coordinator.commit_slot(
                    id,
                    managed.ctl_socket.clone(),
                    eviction_vmstate_path,
                    Arc::clone(&managed.slot_evicted),
                    true,
                );
                self.sandboxes.insert(id.clone(), managed);
                Ok(true)
            }
            Err(error) => {
                self.config.macos_slot_coordinator.release_slot(id);
                old.slot_evicted.store(true, Ordering::Release);
                self.sandboxes.insert(id.clone(), old);
                Err(error)
            }
        }
    }

    /// Flushes a `dormant_upper/` OCI-whiteout `tar` delta into the live guest
    /// rootfs via `Payload::ApplyDormantUpperTar` (ADR-014 §4.2).
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError::NotFound`] if `id` is absent or
    /// [`AppleVzRuntimeError::GuestAgent`] if the guest agent fails.
    pub fn apply_dormant_upper_tar(
        &self,
        id: &SandboxId,
        tar_bytes: Vec<u8>,
    ) -> Result<(), AppleVzRuntimeError> {
        let sandbox = self
            .sandboxes
            .get(id)
            .ok_or_else(|| AppleVzRuntimeError::NotFound(id.clone()))?;
        sandbox
            .guest_agent
            .apply_dormant_upper_tar(0, None, tar_bytes)
            .map(|_| ())
            .map_err(AppleVzRuntimeError::GuestAgent)
    }

    /// Returns a cloneable, lock-free [`VzExecHandle`] for a running sandbox so
    /// multiple callers can execute commands in parallel over Virtio-VSOCK.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError::NotFound`] or [`AppleVzRuntimeError::Control`]
    /// if the sandbox is absent, paused, or evicted.
    pub fn exec_handle(&self, id: &SandboxId) -> Result<VzExecHandle, AppleVzRuntimeError> {
        if self.evicted.contains_key(id) {
            return Err(AppleVzRuntimeError::Control(format!(
                "cannot exec in paused/evicted sandbox {id}"
            )));
        }
        let sandbox = self
            .sandboxes
            .get(id)
            .ok_or_else(|| AppleVzRuntimeError::NotFound(id.clone()))?;
        if sandbox.lifecycle.is_paused() {
            return Err(AppleVzRuntimeError::Control(format!(
                "cannot exec in paused sandbox {id}"
            )));
        }
        if sandbox.slot_evicted.load(Ordering::Acquire) {
            return Err(AppleVzRuntimeError::Control(format!(
                "macOS sandbox {id} was LRU-evicted from its physical slot; call ensure_slot_resident before exec"
            )));
        }
        let macos_lease = if sandbox.guest_os == VzGuestOs::MacOs {
            Some(self.config.macos_slot_coordinator.acquire_exec_lease(id)?)
        } else {
            None
        };
        Ok(VzExecHandle {
            guest_agent: sandbox.guest_agent.clone(),
            proxy_env: sandbox.proxy_env.clone(),
            template_env: sandbox.policy.template_env.clone(),
            template_workdir: sandbox.policy.template_workdir.clone(),
            macos_lease,
        })
    }

    /// Progressively inflates `virtio-balloon` on active VMs under host RAM
    /// pressure to return unused Linux page cache straight to macOS.
    pub fn reclaim_memory_under_pressure(&mut self) -> usize {
        let floor_mib = self.config.min_balloon_mib.max(64);
        let step_mib = self.config.balloon_step_mib.max(16);
        let mut reclaimed = 0_usize;
        for sandbox in self.sandboxes.values_mut() {
            if sandbox.lifecycle.is_paused()
                || sandbox.slot_evicted.load(Ordering::Acquire)
                || sandbox.balloon_target_mib <= floor_mib
            {
                continue;
            }
            let next_mib = sandbox
                .balloon_target_mib
                .saturating_sub(step_mib)
                .max(floor_mib);
            let target_bytes = next_mib.saturating_mul(1024 * 1024);
            let cmd = serde_json::json!({
                "cmd": "balloon",
                "target_bytes": target_bytes,
            })
            .to_string();
            if send_ctl_command(&sandbox.ctl_socket, &cmd).is_ok() {
                sandbox.balloon_target_mib = next_mib;
                reclaimed += 1;
            }
        }
        reclaimed
    }

    /// Progressively deflates `virtio-balloon` back toward each active VM's
    /// configured memory limit when host RAM drops below `balloon_deflate_mem_pct`,
    /// eliminating the one-way Apple VZ balloon ratchet (Issue #145).
    ///
    /// Returns `(deflated_vms, remaining_inflated_vms)`.
    pub fn deflate_balloon_under_relief(&mut self) -> (usize, usize) {
        let step_mib = self.config.balloon_step_mib.max(16);
        let mut deflated = 0_usize;
        let mut remaining_inflated = 0_usize;
        for sandbox in self.sandboxes.values_mut() {
            if sandbox.lifecycle.is_paused() || sandbox.slot_evicted.load(Ordering::Acquire) {
                continue;
            }
            let ceiling_mib = u64::from(sandbox.spec.memory_mib);
            if sandbox.balloon_target_mib >= ceiling_mib {
                continue;
            }
            let next_mib = sandbox
                .balloon_target_mib
                .saturating_add(step_mib)
                .min(ceiling_mib);
            let target_bytes = next_mib.saturating_mul(1024 * 1024);
            let cmd = serde_json::json!({
                "cmd": "balloon",
                "target_bytes": target_bytes,
            })
            .to_string();
            if send_ctl_command(&sandbox.ctl_socket, &cmd).is_ok() {
                sandbox.balloon_target_mib = next_mib;
                deflated += 1;
            }
            if sandbox.balloon_target_mib < ceiling_mib {
                remaining_inflated += 1;
            }
        }
        (deflated, remaining_inflated)
    }

    /// Pre-bakes a reusable hardware golden snapshot (`vmstate.vz` + APFS
    /// `clonefile` rootfs) for `(vcpu_count, memory_mib)` so subsequent
    /// launches skip Linux kernel boot and restore in ~150-200 ms.
    ///
    /// Returns `Ok(true)` if newly baked, or `Ok(false)` if already cached or
    /// golden snapshots are disabled.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError`] if baking the template VM fails.
    pub fn prewarm_golden(
        &mut self,
        vcpu_count: u8,
        memory_mib: u32,
    ) -> Result<bool, AppleVzRuntimeError> {
        if !self.config.golden_snapshots {
            return Ok(false);
        }
        let base_rootfs = self.config.default_rootfs_image.clone();
        if !base_rootfs.is_file() {
            return Ok(false);
        }
        self.ensure_golden_template(&base_rootfs, vcpu_count.max(1), memory_mib.max(128))
    }

    fn resolve_vz_settings(
        &self,
        policy: &SandboxPolicy,
        spec: &SandboxSpec,
    ) -> EffectiveVzSettings {
        let effective_memory_mib = u64::from(spec.memory_mib.max(128));
        let mut settings = if let Some(profile_name) = policy.profile.as_deref()
            && let Some(profile) = self.config.profiles.get(profile_name)
        {
            let (kernel_image, initrd_image) = if let Some(kernel_ref) = &profile.kernel_ref {
                let custom_kernel = PathBuf::from(kernel_ref);
                let initrd = discover_sibling_initrd(&custom_kernel);
                (custom_kernel, initrd)
            } else {
                (
                    self.config.kernel_image.clone(),
                    self.config.initrd_image.clone(),
                )
            };
            let rootfs_override = profile.rootfs_ref.as_deref().map(PathBuf::from);
            let boot_args = profile
                .boot_args
                .clone()
                .unwrap_or_else(|| self.config.boot_args.clone());
            let initial_balloon_target_mib = profile.balloon_mib.and_then(|reclaim_mib| {
                if reclaim_mib == 0 {
                    return None;
                }
                let floor = self.config.min_balloon_mib.max(64);
                let target = effective_memory_mib
                    .saturating_sub(u64::from(reclaim_mib))
                    .max(floor);
                (target < effective_memory_mib).then_some(target)
            });
            EffectiveVzSettings {
                kernel_image,
                initrd_image,
                rootfs_override,
                boot_args,
                evict_on_pause: self.config.evict_on_pause && profile.evict_on_pause,
                initial_balloon_target_mib,
                golden_snapshot: profile.golden_snapshot.clone(),
            }
        } else {
            let default_golden = if policy.profile.is_none() && policy.template.is_none() {
                self.config.profiles.get("default").and_then(|profile| {
                    let golden = profile.golden_snapshot.as_ref()?;
                    if spec.vcpu_count != profile.default_vcpu_count
                        || spec.memory_mib != profile.default_memory_mib
                    {
                        return None;
                    }
                    Some(golden.clone())
                })
            } else {
                None
            };
            EffectiveVzSettings {
                kernel_image: self.config.kernel_image.clone(),
                initrd_image: self.config.initrd_image.clone(),
                rootfs_override: None,
                boot_args: self.config.boot_args.clone(),
                evict_on_pause: self.config.evict_on_pause,
                initial_balloon_target_mib: None,
                golden_snapshot: default_golden,
            }
        };
        if let Some(tmpl_golden) = &policy.template_snapshot {
            settings.golden_snapshot = Some(tmpl_golden.clone());
        }
        if let Some(init_path) = &policy.template_init_path {
            settings.boot_args =
                template_builder::apply_init_to_boot_args(&settings.boot_args, init_path);
        }
        settings
    }

    fn golden_dir(
        &self,
        settings: &EffectiveVzSettings,
        base_rootfs: &Path,
        vcpu_count: u8,
        memory_mib: u32,
    ) -> PathBuf {
        let mut sig = String::new();
        sig.push_str(env::consts::ARCH);
        sig.push('|');
        append_file_sig(&mut sig, &settings.kernel_image);
        if let Some(initrd) = &settings.initrd_image {
            append_file_sig(&mut sig, initrd);
        }
        append_file_sig(&mut sig, base_rootfs);
        sig.push('|');
        sig.push_str(&settings.boot_args);
        sig.push('|');
        sig.push_str(if self.config.enable_rosetta {
            "rosetta=1"
        } else {
            "rosetta=0"
        });
        sig.push('|');
        sig.push_str(&vcpu_count.to_string());
        sig.push('x');
        sig.push_str(&memory_mib.to_string());
        sig.push_str("|vdb=64g");
        let key = fnv1a_hex(sig.as_bytes());
        self.config.work_dir.join("golden").join(key)
    }

    fn golden_is_ready(golden_dir: &Path) -> bool {
        let ready_path = golden_dir.join("ready.json");
        if !ready_path.is_file()
            || !golden_dir.join("vmstate.vz").is_file()
            || !golden_dir.join("rootfs.ext4").is_file()
            || !golden_dir.join("machine-id.bin").is_file()
        {
            return false;
        }
        let Ok(raw) = fs::read_to_string(&ready_path) else {
            return false;
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) else {
            return false;
        };
        value
            .get("arch")
            .and_then(serde_json::Value::as_str)
            .is_none_or(|arch| arch == env::consts::ARCH)
    }

    fn ensure_golden_template(
        &mut self,
        base_rootfs: &Path,
        vcpu_count: u8,
        memory_mib: u32,
    ) -> Result<bool, AppleVzRuntimeError> {
        let spec = SandboxSpec {
            image_ref: base_rootfs.display().to_string(),
            vcpu_count,
            memory_mib,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let policy = SandboxPolicy::default();
        let settings = self.resolve_vz_settings(&policy, &spec);
        let golden_dir = self.golden_dir(&settings, base_rootfs, vcpu_count, memory_mib);
        if Self::golden_is_ready(&golden_dir) {
            return Ok(false);
        }
        let golden_root = self.config.work_dir.join("golden");
        fs::create_dir_all(&golden_root)?;
        let lock_path = golden_dir.with_extension("lock");
        let Ok(mut lock_file) = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        else {
            // Another worker/process is actively baking this golden template.
            return Ok(false);
        };
        let _ = writeln!(lock_file, "{}", std::process::id());
        drop(lock_file);

        let bake_result = (|| -> Result<bool, AppleVzRuntimeError> {
            static BAKE_SEQ: AtomicU64 = AtomicU64::new(1);
            let seq = BAKE_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_id = SandboxId::new(format!("golden-bake-{}-{seq}", std::process::id()))
                .map_err(|e| AppleVzRuntimeError::Control(e.to_string()))?;
            let tmp_dir = golden_root.join(format!("tmp-{}-{seq}", std::process::id()));
            fs::create_dir_all(&tmp_dir)?;
            let rootfs_path = tmp_dir.join("rootfs.ext4");
            let machine_id_path = tmp_dir.join("machine-id.bin");
            let _ = clone_file_cow(base_rootfs, &rootfs_path)?;
            let mut managed = self.boot_vm_instance(
                &tmp_id,
                &spec,
                &policy,
                &settings,
                tmp_dir.clone(),
                rootfs_path.clone(),
                machine_id_path.clone(),
                None,
                None,
                None,
                false,
                true,
            )?;

            let save_res = (|| -> Result<(), AppleVzRuntimeError> {
                send_ctl_command(&managed.ctl_socket, r#"{"cmd":"pause"}"#)?;
                fs::create_dir_all(&golden_dir)?;
                let vmstate_path = golden_dir.join("vmstate.vz");
                let save_cmd = serde_json::json!({
                    "cmd": "save",
                    "state_path": vmstate_path.display().to_string(),
                })
                .to_string();
                send_ctl_command(&managed.ctl_socket, &save_cmd)?;
                if !vmstate_path.is_file() {
                    return Err(AppleVzRuntimeError::Control(
                        "golden saveMachineStateTo did not produce vmstate.vz".to_owned(),
                    ));
                }
                let _ = clone_file_cow(&rootfs_path, &golden_dir.join("rootfs.ext4"))?;
                fs::copy(&machine_id_path, golden_dir.join("machine-id.bin"))?;
                let ready_tmp = golden_dir.join("ready.json.tmp");
                let ready_payload = serde_json::json!({
                    "arch": env::consts::ARCH,
                    "vcpu_count": vcpu_count,
                    "memory_mib": memory_mib,
                    "rosetta": self.config.enable_rosetta,
                })
                .to_string();
                fs::write(&ready_tmp, ready_payload)?;
                fs::rename(&ready_tmp, golden_dir.join("ready.json"))?;
                Ok(())
            })();

            stop_managed_vm(&mut managed);
            let _ = fs::remove_dir_all(&tmp_dir);
            save_res.map(|()| true)
        })();

        let _ = fs::remove_file(&lock_path);
        bake_result
    }

    /// Cleans up orphaned `mabox-vz-helper` processes left behind by a prior
    /// crashed dev server.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError::Io`] if scanning the sandbox directory fails.
    pub fn cleanup_orphaned_processes(&self) -> Result<usize, AppleVzRuntimeError> {
        let sandboxes_dir = self.config.work_dir.join("sandboxes");
        if !sandboxes_dir.is_dir() {
            return Ok(0);
        }
        let mut cleaned = 0_usize;
        for entry in fs::read_dir(&sandboxes_dir)? {
            let entry = entry?;
            let pid_file = entry.path().join("vz.pid");
            if !pid_file.is_file() {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&pid_file)
                && let Ok(pid) = raw.trim().parse::<i32>()
                && pid > 0
            {
                #[cfg(unix)]
                {
                    use nix::sys::signal::{Signal, kill};
                    use nix::unistd::Pid;
                    if kill(Pid::from_raw(pid), Signal::SIGTERM).is_ok() {
                        cleaned += 1;
                    }
                }
            }
            let _ = fs::remove_file(&pid_file);
        }
        Ok(cleaned)
    }

    fn ensure_helper_binary(&mut self) -> Result<PathBuf, AppleVzRuntimeError> {
        if let Some(path) = &self.resolved_helper_bin
            && path.is_file()
        {
            return Ok(path.clone());
        }
        if let Some(configured) = &self.config.helper_bin
            && configured.is_file()
        {
            self.resolved_helper_bin = Some(configured.clone());
            return Ok(configured.clone());
        }
        #[cfg(target_os = "macos")]
        {
            static BUILD_SEQ: AtomicU64 = AtomicU64::new(1);
            let bin_dir = self.config.work_dir.join("bin");
            fs::create_dir_all(&bin_dir)?;
            let source_hash = fnv1a_hex(VZ_HELPER_SWIFT_SOURCE.as_bytes());
            let target = bin_dir.join(format!("mabox-vz-helper-{source_hash}"));
            if target.is_file() {
                self.resolved_helper_bin = Some(target.clone());
                return Ok(target);
            }

            let seq = BUILD_SEQ.fetch_add(1, Ordering::Relaxed);
            let build_dir =
                bin_dir.join(format!("build-{}-{seq}-{source_hash}", std::process::id()));
            fs::create_dir_all(&build_dir)?;
            let swift_path = build_dir.join("vz_helper.swift");
            let ent_path = build_dir.join("entitlements.plist");
            let staged_bin = build_dir.join("mabox-vz-helper");
            fs::write(&swift_path, VZ_HELPER_SWIFT_SOURCE)?;
            fs::write(&ent_path, VZ_ENTITLEMENTS_PLIST)?;

            let compile_out = Command::new("swiftc")
                .args(["-O", "-framework", "Virtualization"])
                .arg(&swift_path)
                .arg("-o")
                .arg(&staged_bin)
                .stdin(Stdio::null())
                .output()
                .map_err(|error| {
                    AppleVzRuntimeError::HelperBuild(format!("failed to invoke swiftc: {error}"))
                })?;
            if !compile_out.status.success() {
                let _ = fs::remove_dir_all(&build_dir);
                return Err(AppleVzRuntimeError::HelperBuild(format!(
                    "swiftc failed: {}",
                    String::from_utf8_lossy(&compile_out.stderr).trim()
                )));
            }

            let sign_out = Command::new("codesign")
                .arg("--entitlements")
                .arg(&ent_path)
                .args(["--force", "-s", "-"])
                .arg(&staged_bin)
                .stdin(Stdio::null())
                .output()
                .map_err(|error| {
                    AppleVzRuntimeError::HelperBuild(format!("failed to invoke codesign: {error}"))
                })?;
            if !sign_out.status.success() {
                let _ = fs::remove_dir_all(&build_dir);
                return Err(AppleVzRuntimeError::HelperBuild(format!(
                    "codesign failed: {}",
                    String::from_utf8_lossy(&sign_out.stderr).trim()
                )));
            }

            fs::rename(&staged_bin, &target)?;
            let _ = fs::remove_dir_all(&build_dir);
            self.resolved_helper_bin = Some(target.clone());
            Ok(target)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AppleVzRuntimeError::Unsupported(
                "Apple Virtualization.framework requires macOS (or an explicit MABOX_VZ_HELPER_BIN mock for tests)"
                    .to_owned(),
            ))
        }
    }

    fn is_macos_guest_request(spec: &SandboxSpec, policy: &SandboxPolicy) -> bool {
        let image = spec.image_ref.trim();
        let lower = image.to_ascii_lowercase();
        if lower == "macos"
            || lower.starts_with("macos://")
            || lower.starts_with("macos:")
            || lower.starts_with("apple-macos:")
        {
            return true;
        }
        if policy
            .profile
            .as_deref()
            .is_some_and(|p| p.to_ascii_lowercase().starts_with("macos"))
        {
            return true;
        }
        load_macos_image_bundle(Path::new(image)).is_some()
    }

    fn resolve_macos_image_bundle(
        &self,
        spec: &SandboxSpec,
    ) -> Result<MacosGuestImageBundle, AppleVzRuntimeError> {
        let raw = spec.image_ref.trim();
        let trimmed = raw
            .strip_prefix("macos://")
            .or_else(|| raw.strip_prefix("macos:"))
            .unwrap_or(raw);
        if !trimmed.is_empty()
            && let Some(bundle) = load_macos_image_bundle(Path::new(trimmed))
        {
            return Ok(bundle);
        }
        if let Some(dir) = &self.config.macos_image_dir
            && let Some(bundle) = load_macos_image_bundle(dir)
        {
            return Ok(bundle);
        }
        if let Some(bundle) = discover_local_macos_image_bundle() {
            return Ok(bundle);
        }
        Err(AppleVzRuntimeError::Control(format!(
            "macOS guest image bundle not found for '{}' (set MABOX_MACOS_IMAGE_DIR or place disk.img, aux.img, and hardware-model.bin under {})",
            spec.image_ref,
            default_local_artifacts_dir().join("macos").display()
        )))
    }

    fn resolve_base_rootfs(
        &self,
        spec: &SandboxSpec,
        settings: &EffectiveVzSettings,
    ) -> Result<PathBuf, AppleVzRuntimeError> {
        if let Some(parsed) = parse_cas_ref(&spec.image_ref) {
            let digest = parsed.map_err(AppleVzRuntimeError::Storage)?;
            let (_blob, path) = self
                .config
                .storage
                .ensure_blob_local(&digest)
                .map_err(AppleVzRuntimeError::Storage)?;
            return Ok(path);
        }
        let candidate = Path::new(&spec.image_ref);
        if candidate.is_file() {
            return Ok(candidate.to_path_buf());
        }
        if let Some(profile_rootfs) = &settings.rootfs_override
            && profile_rootfs.is_file()
        {
            return Ok(profile_rootfs.clone());
        }
        if self.config.default_rootfs_image.is_file() {
            return Ok(self.config.default_rootfs_image.clone());
        }
        Err(AppleVzRuntimeError::Control(format!(
            "rootfs image {} does not exist (and default {} is missing); run `mabox init` or set MABOX_ROOTFS_IMAGE",
            spec.image_ref,
            self.config.default_rootfs_image.display()
        )))
    }

    /// Builds an OCI-backed dynamic template on Apple `Virtualization.framework`.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError`] if OCI pull, `ext4` packing, CAS import,
    /// VM step execution, or snapshot creation fails.
    #[allow(clippy::too_many_lines)]
    pub fn build_template(
        &mut self,
        tenant: &str,
        template_id: &str,
        version: u64,
        spec: &TemplateSpec,
    ) -> Result<TemplateBuildOutcome, AppleVzRuntimeError> {
        self.build_template_with_parent(tenant, template_id, version, spec, None)
    }

    /// Builds a dynamic template on Apple VZ, either from an OCI image / CAS
    /// rootfs or incrementally via APFS `CoW` fork from a `Ready` parent template
    /// (`parent`, Issue #123).
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError`] if OCI pull, parent artifact resolution,
    /// `ext4` packing, CAS import, VM step execution, or snapshot creation fails.
    #[allow(clippy::too_many_lines)]
    pub fn build_template_with_parent(
        &mut self,
        tenant: &str,
        template_id: &str,
        version: u64,
        spec: &TemplateSpec,
        parent: Option<&mabox_control::ResolvedParentTemplate>,
    ) -> Result<TemplateBuildOutcome, AppleVzRuntimeError> {
        if spec.dockerfile.is_some() {
            return Err(AppleVzRuntimeError::Unsupported(
                "BuildKit Dockerfile builds (`--build-engine buildkit`) require a Linux Firecracker node with MABOX_BUILDKIT_RUNNER_CMD configured; use the default native Dockerfile frontend (`--build-engine native`) on macOS Apple VZ".to_owned(),
            ));
        }
        let mut logs = Vec::new();
        let safe_tenant = template_builder::sanitize_template_path_segment(tenant);
        let safe_template = template_builder::sanitize_template_path_segment(template_id);
        let staging_dir = self
            .config
            .work_dir
            .join("template-builds")
            .join(&safe_tenant)
            .join(format!("{safe_template}-v{version}"));
        let _ = fs::remove_dir_all(&staging_dir);
        fs::create_dir_all(&staging_dir).map_err(AppleVzRuntimeError::Io)?;

        let res: Result<TemplateBuildOutcome, AppleVzRuntimeError> = (|| {
            let mut resolved_oci_digest = None;
            let mut oci_metadata = TemplateOciMetadata::default();
            let mut init_path = None;
            let mut parent_golden_for_fork: Option<GoldenSnapshotRef> = None;

            let base_blob = if let Some(parent) = parent {
                let protected = template_builder::protect_parent_template_artifacts(
                    &self.config.storage,
                    parent,
                    None,
                );
                resolved_oci_digest.clone_from(&parent.resolved_oci_digest);
                oci_metadata = parent.oci_metadata.clone();
                init_path.clone_from(&parent.init_path);
                parent_golden_for_fork.clone_from(&parent.golden_snapshot);
                logs.push(format!(
                    "apple-vz: incremental CoW build from parent {} v{} (protected {} CAS digests)",
                    parent.template_id,
                    parent.version,
                    protected.len()
                ));
                if let Some(digest_hex) = parent.rootfs_digest.as_deref() {
                    let digest = mabox_storage::Digest::parse(digest_hex)
                        .map_err(AppleVzRuntimeError::Storage)?;
                    self.config
                        .storage
                        .ensure_blob_local(&digest)
                        .map_err(AppleVzRuntimeError::Storage)?
                        .0
                } else if let Some(parsed) = parse_cas_ref(&spec.base_image) {
                    let digest = parsed.map_err(AppleVzRuntimeError::Storage)?;
                    self.config
                        .storage
                        .ensure_blob_local(&digest)
                        .map_err(AppleVzRuntimeError::Storage)?
                        .0
                } else {
                    self.config
                        .storage
                        .put_file(&self.config.default_rootfs_image)
                        .map_err(AppleVzRuntimeError::Storage)?
                }
            } else if template_builder::is_oci_base_image(&spec.base_image) {
                logs.push(format!("apple-vz: pulling OCI image {}", spec.base_image));
                let cache_dir = self.config.work_dir.join("oci-cache");
                let built = template_builder::prepare_oci_rootfs_blocking(
                    spec,
                    &staging_dir,
                    Some(cache_dir),
                    true,
                )
                .map_err(AppleVzRuntimeError::Control)?;
                let ext4_path = built.ext4_path.as_ref().ok_or_else(|| {
                    AppleVzRuntimeError::Control("OCI builder did not produce rootfs.ext4".into())
                })?;
                resolved_oci_digest = Some(built.resolved_manifest_digest.clone());
                oci_metadata = template_builder::oci_config_to_metadata(&built.config);
                init_path = Some(template_builder::default_oci_init_path());
                self.config
                    .storage
                    .put_file(ext4_path)
                    .map_err(AppleVzRuntimeError::Storage)?
            } else if let Some(parsed) = parse_cas_ref(&spec.base_image) {
                let digest = parsed.map_err(AppleVzRuntimeError::Storage)?;
                self.config
                    .storage
                    .ensure_blob_local(&digest)
                    .map_err(AppleVzRuntimeError::Storage)?
                    .0
            } else {
                let path = if Path::new(&spec.base_image).is_file() {
                    PathBuf::from(&spec.base_image)
                } else {
                    self.config.default_rootfs_image.clone()
                };
                self.config
                    .storage
                    .put_file(&path)
                    .map_err(AppleVzRuntimeError::Storage)?
            };

            let rootfs_digest = base_blob.digest.as_str().to_owned();
            let cache_key = if let Some(parent) = parent {
                template_builder::compute_incremental_template_cache_key(parent, &spec.steps)
            } else {
                let cache_seed = resolved_oci_digest
                    .as_deref()
                    .unwrap_or(rootfs_digest.as_str());
                template_builder::compute_template_cache_key(cache_seed, &spec.steps)
            };

            let mut golden_snapshot = None;
            if spec.bake_snapshot || !spec.steps.is_empty() {
                let bake_sandbox_name = template_builder::format_template_bake_sandbox_name(
                    tenant,
                    template_id,
                    version,
                );
                let bake_id = SandboxId::new(bake_sandbox_name.clone())
                    .map_err(|e| AppleVzRuntimeError::Control(e.to_string()))?;
                let checkpoint_id = format!("golden-v{version}");
                let checkpoint_ref = CheckpointRef::new(checkpoint_id.clone());
                let build_spec = SandboxSpec {
                    image_ref: format_cas_ref(&base_blob.digest),
                    vcpu_count: spec.vcpu_count,
                    memory_mib: spec.memory_mib,
                    hard_ttl: Some(Duration::from_secs(3600)),
                    lease_ttl: Some(Duration::from_secs(600)),
                    renewal_window: Duration::from_secs(30),
                };
                if let Some(pg) = &parent_golden_for_fork {
                    let build_policy =
                        template_builder::build_isolated_incremental_build_policy_for_host(
                            spec,
                            init_path.clone(),
                            false,
                        );
                    let parent_cp = CheckpointRef::from_source(
                        pg.source_sandbox.clone(),
                        pg.checkpoint_id.clone(),
                    );
                    logs.push(format!(
                        "apple-vz: APFS CoW-forking parent Golden Snapshot {}/{} (RestoreMode::Disk)",
                        pg.source_sandbox, pg.checkpoint_id
                    ));
                    self.restore_from_with_policy(
                        &bake_id,
                        &pg.source_sandbox,
                        &parent_cp,
                        &build_policy,
                    )?;
                } else {
                    let build_policy =
                        template_builder::build_isolated_build_policy(spec, init_path.clone());
                    self.launch_with_policy_internal(&bake_id, &build_spec, &build_policy, true)?;
                }
                let run_res: Result<GoldenSnapshotRef, AppleVzRuntimeError> = (|| {
                    let mut req_id = 1_u64;
                    template_builder::wait_for_build_sandbox_ready(
                        self,
                        &bake_id,
                        &mut req_id,
                        template_builder::default_build_ready_timeout(),
                    )
                    .map_err(AppleVzRuntimeError::Control)?;
                    template_builder::run_build_steps_on_runtime(
                        self,
                        &bake_id,
                        &spec.steps,
                        &mut oci_metadata,
                        &mut req_id,
                        &mut logs,
                    )
                    .map_err(AppleVzRuntimeError::Control)?;
                    self.pause(&bake_id)?;
                    self.snapshot(&bake_id, &checkpoint_ref)?;
                    Ok(GoldenSnapshotRef {
                        source_sandbox: bake_sandbox_name.clone(),
                        checkpoint_id: checkpoint_id.clone(),
                        working_set: None,
                    })
                })();
                let destroy_res = self.destroy(&bake_id);
                let baked = run_res?;
                destroy_res?;
                golden_snapshot = Some(baked);
            }

            Ok(TemplateBuildOutcome {
                resolved_oci_digest,
                rootfs_digest: Some(rootfs_digest),
                golden_snapshot,
                init_path,
                oci_metadata,
                cache_key: Some(cache_key),
                logs,
                ..TemplateBuildOutcome::default()
            })
        })();
        template_builder::cleanup_staging_dir(&staging_dir);
        res
    }

    fn policy_uses_builtin_proxy(policy: &SandboxPolicy) -> bool {
        crate::egress_proxy::policy_uses_builtin_proxy(policy)
            || policy.network.default_egress == NetworkAction::Deny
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

    /// Hot-reloads the running Apple VZ sandbox's host-side `mabox-proxy` policy.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError`] when the sandbox or its active proxy cannot
    /// be found or policy resolution fails.
    pub fn update_egress_proxy_policy(
        &mut self,
        id: &SandboxId,
        network: &mabox_control::NetworkPolicy,
        drain_active: bool,
    ) -> Result<(Option<String>, Option<String>), AppleVzRuntimeError> {
        let Some(record) = self.sandboxes.get(id) else {
            return Err(AppleVzRuntimeError::Policy(format!(
                "sandbox {} not found on Apple VZ runtime",
                id.as_str()
            )));
        };
        let Some(handle) = record.proxy_handle.as_ref() else {
            return Err(AppleVzRuntimeError::Policy(format!(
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
        .map_err(AppleVzRuntimeError::Policy)
    }

    fn resolve_secret_value(
        &self,
        secret_ref: &str,
        name: &str,
        tenant: Option<&str>,
    ) -> Result<String, AppleVzRuntimeError> {
        crate::egress_proxy::resolve_proxy_secret(
            &self.secret_resolver,
            &self.config.secret_overrides,
            secret_ref,
            name,
            tenant,
        )
        .map_err(AppleVzRuntimeError::Policy)
    }

    #[allow(clippy::type_complexity)]
    fn start_proxy_for_policy(
        &self,
        id: &SandboxId,
        sandbox_dir: &Path,
        vsock_socket: &Path,
        policy: &SandboxPolicy,
    ) -> Result<
        (
            Option<ProxyServerHandle>,
            BTreeMap<String, String>,
            Option<PathBuf>,
        ),
        AppleVzRuntimeError,
    > {
        let mut normalized = policy.clone();
        normalized.ensure_secret_placeholders();
        if !Self::policy_uses_builtin_proxy(&normalized) {
            return Ok((None, BTreeMap::new(), None));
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
        .map_err(AppleVzRuntimeError::Policy)?;

        proxy_env.insert("HTTP_PROXY".to_owned(), GUEST_PROXY_ENV_URL.to_owned());
        proxy_env.insert("HTTPS_PROXY".to_owned(), GUEST_PROXY_ENV_URL.to_owned());
        proxy_env.insert("http_proxy".to_owned(), GUEST_PROXY_ENV_URL.to_owned());
        proxy_env.insert("https_proxy".to_owned(), GUEST_PROXY_ENV_URL.to_owned());
        if !normalized.network.allow_private_ips {
            proxy_env.insert("NO_PROXY".to_owned(), "127.0.0.1,localhost".to_owned());
            proxy_env.insert("no_proxy".to_owned(), "127.0.0.1,localhost".to_owned());
        }
        let needs_mitm_ca = crate::egress_proxy::policy_requires_mitm_ca(&normalized);
        if needs_mitm_ca {
            proxy_env.insert("SSL_CERT_FILE".to_owned(), GUEST_PROXY_CA_PATH.to_owned());
            proxy_env.insert(
                "NODE_EXTRA_CA_CERTS".to_owned(),
                GUEST_PROXY_CA_PATH.to_owned(),
            );
            proxy_env.insert("CURL_CA_BUNDLE".to_owned(), GUEST_PROXY_CA_PATH.to_owned());
            proxy_env.insert(
                "REQUESTS_CA_BUNDLE".to_owned(),
                GUEST_PROXY_CA_PATH.to_owned(),
            );
        }

        let sandbox_name = id.as_str().to_owned();
        let emit_all_audit = env::var_os("MABOX_PROXY_AUDIT").is_some();
        let audit: AuditCallback = Arc::new(move |event: ProxyAuditEvent| {
            let is_security_alert = matches!(
                event.decision,
                ProxyDecision::BlockedCrossHostExfil | ProxyDecision::BlockedPlaintextSecret
            );
            if (emit_all_audit || is_security_alert)
                && let Ok(encoded) = event.to_json()
            {
                eprintln!("mabox_proxy_audit sandbox_id={sandbox_name} event={encoded}");
            }
        });

        let proxy_socket = PathBuf::from(format!(
            "{}_{GUEST_EGRESS_PROXY_PORT}",
            vsock_socket.display()
        ));
        #[cfg(unix)]
        let handle = EgressProxyServer::spawn_unix(&proxy_socket, proxy_policy, Some(audit))
            .map_err(AppleVzRuntimeError::Proxy)?;
        #[cfg(not(unix))]
        let handle: ProxyServerHandle = {
            let _ = (&proxy_socket, proxy_policy, audit);
            return Err(AppleVzRuntimeError::Unsupported(
                "Unix-socket egress proxy requires Unix".to_owned(),
            ));
        };

        let ca_path = sandbox_dir.join("proxy-ca.pem");
        fs::write(&ca_path, handle.ca_cert_pem())?;
        Ok((Some(handle), proxy_env, Some(ca_path)))
    }

    #[allow(clippy::too_many_lines)]
    fn prepare_host_shares(
        &self,
        sandbox_id: &str,
        sandbox_dir: &Path,
        policy: &SandboxPolicy,
    ) -> Result<PreparedVzMounts, AppleVzRuntimeError> {
        let volumes_root = self.volumes_root();
        let stage_dir = sandbox_dir.join("stage");
        fs::create_dir_all(&stage_dir)?;

        // Always attach the standard per-sandbox staging VirtioFS share read-only
        // so the Virtio device topology stays identical across snapshots and
        // forks, and zero-copy overlayfs lowerdirs are hardware-immutable.
        let mut shares = vec![VzShareConfig {
            tag: STAGE_MOUNT_TAG.to_owned(),
            host_path: stage_dir.display().to_string(),
            read_only: true,
        }];
        let mut shadow_copies = Vec::new();
        let mut direct_stage_shadow = false;
        let mut extra_disks = Vec::new();
        let mut block_mounts = Vec::new();
        let mut data_disk_path = None;
        let mut shared_posix_lease = None;
        let mut volume_disks = Vec::new();

        let tenant = policy
            .labels
            .get("mabox.tenant")
            .map_or("default", String::as_str);

        let shadow_count = policy
            .mounts
            .iter()
            .filter(|m| m.kind == MountKind::Shadow)
            .count();

        for (idx, mount) in policy.mounts.iter().enumerate() {
            match mount.kind {
                MountKind::HostPath => {
                    let source = PathBuf::from(&mount.source);
                    if !source.exists() {
                        return Err(AppleVzRuntimeError::Policy(format!(
                            "host_path mount {} source {} does not exist",
                            mount.name, mount.source
                        )));
                    }
                    let read_only = mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
                    shares.push(VzShareConfig {
                        tag: format!("mabox_m{idx}"),
                        host_path: source.display().to_string(),
                        read_only,
                    });
                }
                MountKind::Shadow => {
                    let source = PathBuf::from(&mount.source);
                    if !source.is_dir() {
                        return Err(AppleVzRuntimeError::Policy(format!(
                            "shadow mount {} source {} must be an existing directory",
                            mount.name, mount.source
                        )));
                    }
                    let read_only = mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
                    if shadow_count == 1 && mount.hide_paths.is_empty() {
                        // Zero-clone fast path: expose the already-scrubbed immutable
                        // lowerdir directly via the read-only `mabox_stage` VirtioFS tag.
                        shares[0].host_path = source.display().to_string();
                        direct_stage_shadow = true;
                        shadow_copies.push((idx, mount.mount_path.clone(), read_only));
                    } else {
                        let staged = stage_dir.join(format!("shadow_{idx}"));
                        if staged.exists() {
                            fs::remove_dir_all(&staged)?;
                        }
                        copy_dir_cow_with_hides(&source, &staged, &mount.hide_paths)?;
                        shadow_copies.push((idx, mount.mount_path.clone(), read_only));
                    }
                }
                MountKind::Block => {
                    let block_idx = block_mounts.len();
                    let (disk_path, disk_cfg, read_only) =
                        Self::prepare_block_mount(sandbox_dir, mount, block_idx)?;
                    extra_disks.push(disk_cfg);
                    if block_idx == 0 {
                        data_disk_path = Some(disk_path);
                    }
                    block_mounts.push(VzBlockMount {
                        block_idx,
                        mount_path: mount.mount_path.clone(),
                        read_only,
                        is_persistent_volume: false,
                    });
                }
                MountKind::Volume => {
                    let Some(cfg) = mount.volume.as_ref() else {
                        return Err(AppleVzRuntimeError::Policy(format!(
                            "persistent volume mount {} is missing volume metadata",
                            mount.name
                        )));
                    };
                    if mabox_control::is_colocated_shared_posix_mount(cfg) {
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
                            .map_err(AppleVzRuntimeError::Policy)?;
                        let read_only =
                            mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
                        shares.push(VzShareConfig {
                            tag: format!("mabox_m{idx}"),
                            host_path: acquired.host_path.display().to_string(),
                            read_only,
                        });
                        shared_posix_lease.get_or_insert_with(|| SharedPosixSandboxLease {
                            sandbox_id: sandbox_id.to_owned(),
                            manager: Arc::clone(&self.shared_posix_volumes),
                        });
                    } else {
                        let block_idx = block_mounts.len();
                        let (disk_path, disk_cfg, read_only) =
                            Self::prepare_volume_mount(&volumes_root, tenant, mount)?;
                        let sync_full = disk_cfg.sync_full;
                        extra_disks.push(disk_cfg);
                        volume_disks.push(VzAttachedVolumeDisk {
                            host_path: disk_path,
                            mount_path: mount.mount_path.clone(),
                            read_only,
                            sync_full,
                        });
                        block_mounts.push(VzBlockMount {
                            block_idx,
                            mount_path: mount.mount_path.clone(),
                            read_only,
                            is_persistent_volume: true,
                        });
                    }
                }
                // Memory mounts are guest tmpfs; host-managed VFS mounts attach inside
                // the Linux microVM over `GUEST_VFS_VSOCK_PORT` (`1028`, FUSE-over-vsock)
                // — zero macFUSE required.
                MountKind::Memory
                | MountKind::ObjectStore
                | MountKind::OciImage
                | MountKind::VirtualFs => {}
            }
        }
        Ok(PreparedVzMounts {
            shares,
            shadow_copies,
            direct_stage_shadow,
            extra_disks,
            block_mounts,
            data_disk_path,
            shared_posix_lease,
            volume_disks,
        })
    }

    fn prepare_volume_mount(
        volumes_root: &Path,
        tenant: &str,
        mount: &mabox_control::MountSpec,
    ) -> Result<(PathBuf, VzExtraDiskConfig, bool), AppleVzRuntimeError> {
        let vol_cfg = mount.volume.as_ref().ok_or_else(|| {
            AppleVzRuntimeError::Policy(format!(
                "persistent volume mount {} is missing volume metadata",
                mount.name
            ))
        })?;
        if vol_cfg.driver != mabox_core::fsm::volume::VolumeDriverKind::BlockUblk {
            return Err(AppleVzRuntimeError::Policy(format!(
                "persistent volume mount {} uses unsupported driver {:?} on Apple VZ",
                mount.name, vol_cfg.driver
            )));
        }
        let safe_tenant = crate::storage_mounts::sanitize_volume_path_segment(tenant, "tenant")
            .map_err(AppleVzRuntimeError::Policy)?;
        let safe_vol =
            crate::storage_mounts::sanitize_volume_path_segment(&vol_cfg.volume_id, "volume_id")
                .map_err(AppleVzRuntimeError::Policy)?;
        let backing = crate::storage_mounts::resolve_persistent_volume_backing_path(
            volumes_root,
            &safe_tenant,
            &safe_vol,
        );
        let read_only = mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
        let opts = crate::storage_mounts::PrepareMountsOptions::default();
        let _needs_guest_format = crate::storage_mounts::ensure_persistent_volume_image_or_sparse(
            &backing,
            vol_cfg.size_mib,
            &opts,
        )
        .map_err(AppleVzRuntimeError::Policy)?;
        let disk_cfg = VzExtraDiskConfig {
            path: backing.display().to_string(),
            read_only,
            sync_full: !read_only,
        };
        Ok((backing, disk_cfg, read_only))
    }

    fn prepare_block_mount(
        sandbox_dir: &Path,
        mount: &mabox_control::MountSpec,
        block_idx: usize,
    ) -> Result<(PathBuf, VzExtraDiskConfig, bool), AppleVzRuntimeError> {
        let source = PathBuf::from(&mount.source);
        if !source.is_file() {
            return Err(AppleVzRuntimeError::Policy(format!(
                "block mount {} source {} must be an existing disk image file",
                mount.name, mount.source
            )));
        }
        let disk_path = if mount.write_mode == MountWriteMode::Ephemeral {
            let cloned = sandbox_dir.join(format!("block_{block_idx}.ext4"));
            let _ = clone_file_cow(&source, &cloned)?;
            cloned
        } else {
            source
        };
        let read_only = mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
        let disk_cfg = VzExtraDiskConfig {
            path: disk_path.display().to_string(),
            read_only: false,
            sync_full: false,
        };
        Ok((disk_path, disk_cfg, read_only))
    }

    fn setup_guest_environment(
        client: &GuestAgentClient,
        ca_path: Option<&Path>,
        policy: &SandboxPolicy,
        prepared: &PreparedVzMounts,
        enable_rosetta: bool,
        restore_mode: bool,
    ) -> Result<(), AppleVzRuntimeError> {
        if let Some(ca_file) = ca_path {
            let ca_bytes = fs::read(ca_file)?;
            client.write_file(11, GUEST_PROXY_CA_PATH, ca_bytes, Some(0o644), true)?;
        }

        if restore_mode {
            return Ok(());
        }

        let Some(script) = build_guest_mount_script(
            policy,
            &prepared.shadow_copies,
            prepared.direct_stage_shadow,
            &prepared.block_mounts,
            enable_rosetta,
        ) else {
            return Ok(());
        };
        let res = client.exec_with_options(
            12,
            "/bin/sh",
            vec!["-c".to_owned(), script],
            None,
            BTreeMap::new(),
            Some(30_000),
        )?;
        if res.exit_code != 0 {
            return Err(AppleVzRuntimeError::Policy(format!(
                "guest mount setup failed (exit={}): {}",
                res.exit_code,
                String::from_utf8_lossy(&res.stderr).trim()
            )));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn boot_vm_instance(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
        settings: &EffectiveVzSettings,
        sandbox_dir: PathBuf,
        rootfs_path: PathBuf,
        machine_id_path: PathBuf,
        restore_state_path: Option<&Path>,
        override_shares: Option<Vec<VzShareConfig>>,
        override_data_disk: Option<PathBuf>,
        skip_mounts: bool,
        attach_golden_placeholder_vdb: bool,
    ) -> Result<ManagedVzSandbox, AppleVzRuntimeError> {
        self.boot_vm_instance_with_guest(
            id,
            spec,
            policy,
            settings,
            sandbox_dir,
            rootfs_path,
            machine_id_path,
            restore_state_path,
            override_shares,
            override_data_disk,
            Vec::new(),
            skip_mounts,
            attach_golden_placeholder_vdb,
            &VzGuestBootMode::Linux,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn boot_vm_instance_with_guest(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
        settings: &EffectiveVzSettings,
        sandbox_dir: PathBuf,
        rootfs_path: PathBuf,
        machine_id_path: PathBuf,
        restore_state_path: Option<&Path>,
        override_shares: Option<Vec<VzShareConfig>>,
        override_data_disk: Option<PathBuf>,
        override_volume_disks: Vec<VzAttachedVolumeDisk>,
        skip_mounts: bool,
        attach_golden_placeholder_vdb: bool,
        guest_boot: &VzGuestBootMode,
    ) -> Result<ManagedVzSandbox, AppleVzRuntimeError> {
        let helper_bin = self.ensure_helper_binary()?;
        let sock_dir = short_socket_dir(id);
        fs::create_dir_all(&sock_dir)?;
        let ctl_socket = sock_dir.join("ctl.sock");
        let vsock_socket = sock_dir.join("v.sock");

        let (proxy_handle, proxy_env, ca_path) =
            self.start_proxy_for_policy(id, &sandbox_dir, &vsock_socket, policy)?;

        let mut prepared = if let Some(existing_shares) = override_shares {
            let stage_dir = sandbox_dir.join("stage");
            fs::create_dir_all(&stage_dir)?;
            let mut shares = existing_shares;
            let mut direct_stage_shadow = false;
            if let Some(first) = shares.first_mut()
                && first.tag == STAGE_MOUNT_TAG
            {
                if dir_has_entries(&stage_dir) || !Path::new(&first.host_path).is_dir() {
                    first.host_path = stage_dir.display().to_string();
                } else {
                    direct_stage_shadow = true;
                }
                first.read_only = true;
            }
            // When falling back to cold boot on restore, re-mount any preserved
            // stage/shadow_{idx} directories or data block disks.
            let restored_shadows = if skip_mounts {
                Vec::new()
            } else if direct_stage_shadow {
                policy
                    .mounts
                    .iter()
                    .enumerate()
                    .filter(|(_, m)| m.kind == MountKind::Shadow)
                    .map(|(idx, m)| {
                        (
                            idx,
                            m.mount_path.clone(),
                            m.read_only || m.write_mode == MountWriteMode::ReadOnly,
                        )
                    })
                    .collect()
            } else {
                collect_existing_shadow_mounts(&stage_dir, policy)
            };
            let (extra_disks, block_mounts) = build_vz_override_block_mounts(
                override_data_disk.as_ref(),
                &override_volume_disks,
                policy,
                skip_mounts,
            );
            PreparedVzMounts {
                shares,
                shadow_copies: restored_shadows,
                direct_stage_shadow,
                extra_disks,
                block_mounts,
                data_disk_path: override_data_disk,
                shared_posix_lease: None,
                volume_disks: override_volume_disks,
            }
        } else {
            self.prepare_host_shares(id.as_str(), &sandbox_dir, policy)?
        };

        let attached_placeholder_vdb =
            prepared.extra_disks.is_empty() && attach_golden_placeholder_vdb;
        if attached_placeholder_vdb {
            let empty_vdb = sandbox_dir.join("empty_vdb.img");
            ensure_sparse_file(&empty_vdb, DEFAULT_DATA_DISK_BYTES)?;
            prepared.extra_disks.push(VzExtraDiskConfig {
                path: empty_vdb.display().to_string(),
                read_only: false,
                sync_full: false,
            });
        }

        if let Some(cache_dir) = &self.config.warm_cache_dir
            && !prepared
                .shares
                .iter()
                .any(|share| share.tag == WARM_CACHE_MOUNT_TAG)
        {
            fs::create_dir_all(cache_dir)?;
            prepared.shares.push(VzShareConfig {
                tag: WARM_CACHE_MOUNT_TAG.to_owned(),
                host_path: cache_dir.display().to_string(),
                read_only: false,
            });
        }

        let (guest_os, hardware_model_path, auxiliary_storage_path, eviction_vmstate_path) =
            match guest_boot {
                VzGuestBootMode::Linux => (VzGuestOs::Linux, None, None, None),
                VzGuestBootMode::MacOs {
                    hardware_model_path,
                    auxiliary_storage_path,
                    eviction_vmstate_path,
                } => (
                    VzGuestOs::MacOs,
                    Some(hardware_model_path.clone()),
                    Some(auxiliary_storage_path.clone()),
                    Some(eviction_vmstate_path.clone()),
                ),
            };
        let effective_memory_mib = if guest_os == VzGuestOs::MacOs {
            spec.memory_mib.max(2048)
        } else {
            spec.memory_mib.max(128)
        };
        let console_log_path = sandbox_dir.join("console.log");
        let helper_cfg = VzHelperConfig {
            guest_os,
            kernel_path: (guest_os == VzGuestOs::Linux)
                .then(|| settings.kernel_image.display().to_string()),
            initrd_path: (guest_os == VzGuestOs::Linux)
                .then(|| {
                    settings
                        .initrd_image
                        .as_ref()
                        .map(|p| p.display().to_string())
                })
                .flatten(),
            boot_args: (guest_os == VzGuestOs::Linux).then(|| settings.boot_args.clone()),
            rootfs_path: rootfs_path.display().to_string(),
            extra_disks: prepared.extra_disks.clone(),
            hardware_model_path: hardware_model_path
                .as_ref()
                .map(|p| p.display().to_string()),
            auxiliary_storage_path: auxiliary_storage_path
                .as_ref()
                .map(|p| p.display().to_string()),
            display_width: (guest_os == VzGuestOs::MacOs).then_some(1920),
            display_height: (guest_os == VzGuestOs::MacOs).then_some(1080),
            display_ppi: (guest_os == VzGuestOs::MacOs).then_some(144),
            enable_keyboard_mouse: (guest_os == VzGuestOs::MacOs).then_some(true),
            console_log_path: console_log_path.display().to_string(),
            ctl_socket_path: ctl_socket.display().to_string(),
            vsock_socket_path: vsock_socket.display().to_string(),
            proxy_vsock_port: GUEST_EGRESS_PROXY_PORT,
            mesh_vsock_port: vz_mesh_vsock_port_for_policy(policy),
            vcpu_count: spec.vcpu_count.max(1),
            memory_mib: effective_memory_mib,
            machine_identifier_path: machine_id_path.display().to_string(),
            restore_state_path: restore_state_path.as_ref().map(|p| p.display().to_string()),
            shares: prepared.shares.clone(),
            enable_nat: false,
            enable_rosetta: guest_os == VzGuestOs::Linux && self.config.enable_rosetta,
        };
        let cfg_path = sandbox_dir.join("vm-config.json");
        fs::write(
            &cfg_path,
            serde_json::to_vec_pretty(&helper_cfg).map_err(|e| {
                AppleVzRuntimeError::Control(format!("failed to encode vm-config.json: {e}"))
            })?,
        )?;

        let stderr_log = fs::File::create(sandbox_dir.join("helper-stderr.log"))?;
        let mut child = Command::new(&helper_bin)
            .arg("--config")
            .arg(&cfg_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_log))
            .spawn()?;
        let parent_stdin = child.stdin.take();

        let _ = fs::write(sandbox_dir.join("vz.pid"), child.id().to_string());

        let guest_agent = GuestAgentClient::new(&vsock_socket, GUEST_AGENT_PORT)
            .with_timeout(Duration::from_secs(60));
        let mut balloon_target_mib = u64::from(effective_memory_mib);

        let boot_result = (|| -> Result<(), AppleVzRuntimeError> {
            wait_for_ctl_socket(
                &ctl_socket,
                &mut child,
                &sandbox_dir,
                self.config.startup_timeout,
            )?;
            wait_for_guest_agent(
                &vsock_socket,
                &mut child,
                &sandbox_dir,
                self.config.startup_timeout,
            )?;
            if guest_os == VzGuestOs::Linux {
                Self::setup_guest_environment(
                    &guest_agent,
                    ca_path.as_deref(),
                    policy,
                    &prepared,
                    self.config.enable_rosetta,
                    skip_mounts,
                )?;
            }
            let default_env = crate::merged_sandbox_default_env(policy, &proxy_env);
            if restore_state_path.is_some() {
                let mut admission =
                    mabox_core::fsm::node::PostRestoreAdmissionFsm::new_restored(true, 1, false);
                crate::execute_post_restore_barrier(
                    &mut admission,
                    &guest_agent,
                    id.as_str(),
                    "vz-restore",
                    &default_env,
                );
                if let Err(err) = admission.check_exec_admission() {
                    return Err(AppleVzRuntimeError::Control(format!(
                        "Apple VZ post-restore entropy reseed failed for {}: {err:?}",
                        id.as_str()
                    )));
                }
            }
            if skip_mounts || !default_env.is_empty() || policy.template_workdir.is_some() {
                let _ = guest_agent
                    .configure_defaults(&default_env, policy.template_workdir.as_deref());
            }
            if should_start_vz_oci_service(guest_os, skip_mounts, policy) {
                let _ = crate::maybe_start_oci_service_process(&guest_agent, policy, &default_env);
            }
            if let Some(target_mib) = settings.initial_balloon_target_mib {
                let target_bytes = target_mib.saturating_mul(1024 * 1024);
                let cmd = serde_json::json!({
                    "cmd": "balloon",
                    "target_bytes": target_bytes,
                })
                .to_string();
                if send_ctl_command(&ctl_socket, &cmd).is_ok() {
                    balloon_target_mib = target_mib;
                }
            }
            Ok(())
        })();

        if let Err(error) = boot_result {
            drop(parent_stdin);
            let _ = child.kill();
            let _ = child.wait();
            if let Some(mut handle) = proxy_handle {
                handle.shutdown();
            }
            let _ = fs::remove_dir_all(&sock_dir);
            return Err(error);
        }

        Ok(ManagedVzSandbox {
            child,
            parent_stdin,
            guest_os,
            sandbox_dir,
            sock_dir,
            ctl_socket,
            guest_agent,
            rootfs_path,
            data_disk_path: prepared.data_disk_path,
            volume_disks: prepared.volume_disks,
            has_placeholder_vdb: attached_placeholder_vdb,
            machine_id_path,
            hardware_model_path,
            auxiliary_storage_path,
            eviction_vmstate_path,
            slot_evicted: Arc::new(AtomicBool::new(false)),
            spec: spec.clone(),
            policy: policy.clone(),
            host_shares: prepared.shares,
            proxy_handle,
            proxy_env,
            balloon_target_mib,
            lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
            _shared_posix_lease: prepared.shared_posix_lease,
        })
    }

    fn checkpoint_dir(&self, source_sandbox: &str, checkpoint_id: &str) -> PathBuf {
        self.config
            .work_dir
            .join("checkpoints")
            .join(sanitize_component(source_sandbox))
            .join(sanitize_component(checkpoint_id))
    }

    pub(crate) fn migration_checkpoint_dir(
        &self,
        source_sandbox: &str,
        checkpoint_id: &str,
    ) -> PathBuf {
        self.checkpoint_dir(source_sandbox, checkpoint_id)
    }

    pub(crate) fn migration_volume_path(
        &self,
        tenant: &str,
        volume_id: &str,
    ) -> Result<PathBuf, AppleVzRuntimeError> {
        let safe_tenant = crate::storage_mounts::sanitize_volume_path_segment(tenant, "tenant")
            .map_err(AppleVzRuntimeError::Policy)?;
        let safe_vol = crate::storage_mounts::sanitize_volume_path_segment(volume_id, "volume_id")
            .map_err(AppleVzRuntimeError::Policy)?;
        let volumes_root = self.volumes_root();
        Ok(
            crate::storage_mounts::resolve_persistent_volume_backing_path(
                &volumes_root,
                &safe_tenant,
                &safe_vol,
            ),
        )
    }

    /// Removes a persisted `AppleVz` checkpoint directory and CAS manifest, then
    /// runs best-effort local/remote GC to reclaim unreferenced blobs.
    ///
    /// # Errors
    ///
    /// Returns [`AppleVzRuntimeError`] when removing the checkpoint files or
    /// running storage GC fails with a non-contention error.
    pub fn remove_checkpoint(
        &self,
        source_sandbox: &str,
        checkpoint_id: &str,
    ) -> Result<Option<mabox_storage::GcReport>, AppleVzRuntimeError> {
        let cp_dir = self.checkpoint_dir(source_sandbox, checkpoint_id);
        match fs::remove_dir_all(&cp_dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(AppleVzRuntimeError::Io(error)),
        }
        self.config
            .storage
            .remove_checkpoint(source_sandbox, checkpoint_id)?;
        match self.config.storage.gc(std::time::SystemTime::now()) {
            Ok(report) => Ok(Some(report)),
            Err(StorageError::GcInProgress) => Ok(None),
            Err(error) => Err(AppleVzRuntimeError::Storage(error)),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn restore_internal(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy_override: Option<&SandboxPolicy>,
        mount_policy_additions: bool,
    ) -> Result<(), AppleVzRuntimeError> {
        if self.sandboxes.contains_key(id) || self.evicted.contains_key(id) {
            return Err(AppleVzRuntimeError::AlreadyExists(id.clone()));
        }
        let cp_dir = self.checkpoint_dir(source_sandbox, &checkpoint.id);
        let meta_path = cp_dir.join("checkpoint.json");
        if !meta_path.is_file() {
            return Err(AppleVzRuntimeError::CheckpointNotFound(format!(
                "{source_sandbox}:{}",
                checkpoint.id
            )));
        }
        let meta: VzCheckpointMetadata =
            serde_json::from_slice(&fs::read(&meta_path)?).map_err(|error| {
                AppleVzRuntimeError::Control(format!("corrupt checkpoint.json: {error}"))
            })?;
        if !meta.arch.is_empty() && meta.arch != env::consts::ARCH {
            return Err(AppleVzRuntimeError::Unsupported(format!(
                "checkpoint {source_sandbox}:{} targets CPU architecture '{}' and cannot be restored on '{}'",
                checkpoint.id,
                meta.arch,
                env::consts::ARCH
            )));
        }

        let sandbox_dir = self
            .config
            .work_dir
            .join("sandboxes")
            .join(sanitize_component(id.as_str()));
        fs::create_dir_all(&sandbox_dir)?;

        let rootfs_filename = if meta.guest_os == VzGuestOs::MacOs {
            "rootfs.img"
        } else {
            "rootfs.ext4"
        };
        let rootfs_path = sandbox_dir.join(rootfs_filename);
        let cp_rootfs = if cp_dir.join(rootfs_filename).is_file() {
            cp_dir.join(rootfs_filename)
        } else {
            cp_dir.join("rootfs.ext4")
        };
        let clone_outcome = clone_file_cow(&cp_rootfs, &rootfs_path)?;

        let machine_id_path = sandbox_dir.join("machine-id.bin");
        let cp_machine_id = cp_dir.join("machine-id.bin");
        if cp_machine_id.is_file() {
            fs::copy(&cp_machine_id, &machine_id_path)?;
        }

        let guest_boot = if meta.guest_os == VzGuestOs::MacOs {
            let aux_dst = sandbox_dir.join("aux.img");
            if meta.has_auxiliary_storage && cp_dir.join("aux.img").is_file() {
                let _ = clone_file_cow(&cp_dir.join("aux.img"), &aux_dst)?;
            }
            let hw_model = meta
                .hardware_model_path
                .clone()
                .map(PathBuf::from)
                .filter(|p| p.is_file())
                .or_else(|| {
                    self.config
                        .macos_image_dir
                        .as_ref()
                        .and_then(|d| load_macos_image_bundle(d))
                        .map(|b| b.hardware_model)
                })
                .ok_or_else(|| {
                    AppleVzRuntimeError::Control(
                        "macOS checkpoint restore requires hardware-model.bin".to_owned(),
                    )
                })?;
            VzGuestBootMode::MacOs {
                hardware_model_path: hw_model,
                auxiliary_storage_path: aux_dst,
                eviction_vmstate_path: sandbox_dir.join("slot-evict.vz"),
            }
        } else {
            VzGuestBootMode::Linux
        };

        // Preserve staged zero-copy overlayfs shadow lowerdirs across
        // pause/evict, resume, and fork via O(1) APFS CoW clones.
        let cp_stage = cp_dir.join("stage");
        if cp_stage.is_dir() {
            let dst_stage = sandbox_dir.join("stage");
            if dst_stage.exists() {
                let _ = fs::remove_dir_all(&dst_stage);
            }
            copy_dir_cow_with_hides(&cp_stage, &dst_stage, &[])?;
        }

        // Preserve any attached `/dev/vdb` block disk via O(1) APFS clonefile.
        let cp_data_disk = cp_dir.join("data.ext4");
        let restored_data_disk = if meta.has_data_disk && cp_data_disk.is_file() {
            let dst_disk = sandbox_dir.join("block_0.ext4");
            let _ = clone_file_cow(&cp_data_disk, &dst_disk)?;
            Some(dst_disk)
        } else {
            None
        };

        // Preserve any snapshotted `MountKind::Volume` persistent disks via O(1) APFS clonefile.
        let policy = policy_override.cloned().unwrap_or(meta.policy);
        let volumes_root = self.volumes_root();
        let restored_volume_disks = materialize_restored_vz_volume_disks(
            &cp_dir,
            &sandbox_dir,
            &volumes_root,
            &policy,
            &meta.volume_disks,
            id.as_str(),
            source_sandbox,
        )?;

        let spec = SandboxSpec {
            image_ref: meta.spec.image_ref,
            vcpu_count: meta.spec.vcpu_count,
            memory_mib: meta.spec.memory_mib,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let settings = self.resolve_vz_settings(&policy, &spec);

        let kernel_matches = meta.kernel_fingerprint.is_empty()
            || meta.kernel_fingerprint == file_fingerprint(&settings.kernel_image);
        let restore_state_path = if policy.restore_mode != mabox_control::RestoreMode::Disk
            && meta.has_vmstate
            && kernel_matches
            && cp_dir.join("vmstate.vz").is_file()
        {
            let staged = sandbox_dir.join("restore.vz");
            let _ = clone_file_cow(&cp_dir.join("vmstate.vz"), &staged)?;
            Some(staged)
        } else {
            None
        };

        let use_policy_mounts = should_use_vz_policy_mounts_on_restore(
            mount_policy_additions,
            meta.has_data_disk,
            restored_volume_disks.len(),
            meta.host_shares.len(),
        );
        let override_shares = if use_policy_mounts {
            None
        } else {
            Some(meta.host_shares.clone())
        };
        let skip_mounts = restore_state_path.is_some() && !use_policy_mounts;
        let attach_placeholder_vdb = restore_state_path.is_some() && meta.has_placeholder_vdb;

        let is_macos_guest = meta.guest_os == VzGuestOs::MacOs;
        if is_macos_guest {
            self.config.macos_slot_coordinator.reserve_slot(id)?;
        }
        let managed = match self.boot_vm_instance_with_guest(
            id,
            &spec,
            &policy,
            &settings,
            sandbox_dir.clone(),
            rootfs_path.clone(),
            machine_id_path.clone(),
            restore_state_path.as_deref(),
            override_shares,
            restored_data_disk.clone(),
            restored_volume_disks.clone(),
            skip_mounts,
            attach_placeholder_vdb,
            &guest_boot,
        ) {
            Ok(managed) => managed,
            Err(_) if restore_state_path.is_some() => {
                // If hardware VM state restore failed (e.g. host OS updated),
                // fall back cleanly to cold-booting the APFS CoW-cloned rootfs
                // and re-mounting any overlayfs/block/host/memory mounts.
                let _ = fs::remove_file(sandbox_dir.join("restore.vz"));
                let cold_override_shares = if use_policy_mounts {
                    None
                } else {
                    Some(meta.host_shares)
                };
                match self.boot_vm_instance_with_guest(
                    id,
                    &spec,
                    &policy,
                    &settings,
                    sandbox_dir,
                    rootfs_path,
                    machine_id_path,
                    None,
                    cold_override_shares,
                    restored_data_disk,
                    restored_volume_disks,
                    false,
                    false,
                    &guest_boot,
                ) {
                    Ok(managed) => managed,
                    Err(error) => {
                        if is_macos_guest {
                            self.config.macos_slot_coordinator.release_slot(id);
                        }
                        return Err(error);
                    }
                }
            }
            Err(error) => {
                if is_macos_guest {
                    self.config.macos_slot_coordinator.release_slot(id);
                }
                return Err(error);
            }
        };

        if is_macos_guest {
            let evict_path = managed
                .eviction_vmstate_path
                .clone()
                .unwrap_or_else(|| managed.sandbox_dir.join("slot-evict.vz"));
            self.config.macos_slot_coordinator.commit_slot(
                id,
                managed.ctl_socket.clone(),
                evict_path,
                Arc::clone(&managed.slot_evicted),
                false,
            );
        }

        self.last_telemetry.insert(
            id.clone(),
            SandboxTelemetrySnapshot {
                proxy_egress_bytes: None,
                paused_storage_bytes: Some(clone_outcome.bytes),
            },
        );
        self.sandboxes.insert(id.clone(), managed);
        Ok(())
    }

    // Live macOS Apple Virtualization.framework macOS-guest boot shell; verified on Apple Silicon.
    #[cfg_attr(mutants, mutants::skip)]
    fn launch_macos_guest_sandbox(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
        settings: &EffectiveVzSettings,
    ) -> Result<(), AppleVzRuntimeError> {
        let bundle = self.resolve_macos_image_bundle(spec)?;
        let sandbox_dir = self
            .config
            .work_dir
            .join("sandboxes")
            .join(sanitize_component(id.as_str()));
        fs::create_dir_all(&sandbox_dir)?;

        let rootfs_path = sandbox_dir.join("rootfs.img");
        let aux_path = sandbox_dir.join("aux.img");
        let machine_id_path = sandbox_dir.join("machine-id.bin");
        let eviction_vmstate_path = sandbox_dir.join("slot-evict.vz");

        let clone_outcome = clone_file_cow(&bundle.disk_image, &rootfs_path)?;
        let _ = clone_file_cow(&bundle.auxiliary_storage, &aux_path)?;

        let staged_golden = if self.config.golden_snapshots
            && let Some(golden_vmstate) = &bundle.golden_vmstate
            && let Some(golden_machine_id) = &bundle.machine_identifier
        {
            fs::copy(golden_machine_id, &machine_id_path)?;
            let staged = sandbox_dir.join("restore.vz");
            let _ = clone_file_cow(golden_vmstate, &staged)?;
            Some(staged)
        } else {
            None
        };

        // Reserve one of the 2 physical macOS VM slots across all worker shards,
        // automatically LRU-evicting an idle macOS sandbox via saveMachineStateTo
        // if both physical slots are currently occupied.
        self.config.macos_slot_coordinator.reserve_slot(id)?;
        let guest_boot = VzGuestBootMode::MacOs {
            hardware_model_path: bundle.hardware_model,
            auxiliary_storage_path: aux_path,
            eviction_vmstate_path: eviction_vmstate_path.clone(),
        };
        let booted = match self.boot_vm_instance_with_guest(
            id,
            spec,
            policy,
            settings,
            sandbox_dir.clone(),
            rootfs_path.clone(),
            machine_id_path.clone(),
            staged_golden.as_deref(),
            None,
            None,
            Vec::new(),
            staged_golden.is_some(),
            false,
            &guest_boot,
        ) {
            Ok(managed) => {
                if let Some(staged) = staged_golden {
                    let _ = fs::remove_file(staged);
                }
                Ok(managed)
            }
            Err(_) if staged_golden.is_some() => {
                if let Some(staged) = staged_golden {
                    let _ = fs::remove_file(staged);
                }
                let _ = fs::remove_file(&machine_id_path);
                self.boot_vm_instance_with_guest(
                    id,
                    spec,
                    policy,
                    settings,
                    sandbox_dir,
                    rootfs_path,
                    machine_id_path,
                    None,
                    None,
                    None,
                    Vec::new(),
                    false,
                    false,
                    &guest_boot,
                )
            }
            Err(error) => Err(error),
        };

        let managed = match booted {
            Ok(managed) => managed,
            Err(error) => {
                self.config.macos_slot_coordinator.release_slot(id);
                return Err(error);
            }
        };

        self.config.macos_slot_coordinator.commit_slot(
            id,
            managed.ctl_socket.clone(),
            eviction_vmstate_path,
            Arc::clone(&managed.slot_evicted),
            false,
        );
        self.last_telemetry.insert(
            id.clone(),
            SandboxTelemetrySnapshot {
                proxy_egress_bytes: None,
                paused_storage_bytes: Some(clone_outcome.bytes),
            },
        );
        self.sandboxes.insert(id.clone(), managed);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn launch_with_policy_internal(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
        attach_placeholder_vdb: bool,
    ) -> Result<(), AppleVzRuntimeError> {
        if self.sandboxes.contains_key(id) || self.evicted.contains_key(id) {
            return Err(AppleVzRuntimeError::AlreadyExists(id.clone()));
        }
        let mut settings = self.resolve_vz_settings(policy, spec);

        if Self::is_macos_guest_request(spec, policy) {
            return self.launch_macos_guest_sandbox(id, spec, policy, &settings);
        }

        let mounts_ok = !policy
            .mounts
            .iter()
            .any(|m| matches!(m.kind, MountKind::HostPath | MountKind::Volume));
        let block_mounts: Vec<_> = policy
            .mounts
            .iter()
            .filter(|mount| mount.kind == MountKind::Block)
            .collect();
        let block_mounts_golden_compatible = match block_mounts.as_slice() {
            [] => true,
            [single] => {
                fs::metadata(&single.source).is_ok_and(|meta| meta.len() == DEFAULT_DATA_DISK_BYTES)
            }
            _ => false,
        };
        let disk_satisfies = |rootfs_file: &Path| -> bool {
            policy.disk_size_mib.is_none_or(|requested_mib| {
                fs::metadata(rootfs_file).is_ok_and(|meta| {
                    meta.len() >= u64::from(requested_mib).saturating_mul(1024 * 1024)
                })
            })
        };

        // Mirror cloud FirecrackerRuntime: if the resolved profile references an
        // explicit Golden Snapshot checkpoint that exists locally, restore from it.
        // Templates baked with a 64 GiB sparse placeholder `/dev/vdb` also warm-
        // restore seamlessly with `MountKind::Block` worktree disks.
        if !attach_placeholder_vdb
            && mounts_ok
            && block_mounts_golden_compatible
            && let Some(golden_ref) = &settings.golden_snapshot
        {
            let cp_ref = CheckpointRef::new(golden_ref.checkpoint_id.clone());
            let cp_dir = self.checkpoint_dir(&golden_ref.source_sandbox, &golden_ref.checkpoint_id);
            let meta_path = cp_dir.join("checkpoint.json");
            if let Ok(raw_meta) = fs::read(&meta_path)
                && let Ok(cp_meta) = serde_json::from_slice::<VzCheckpointMetadata>(&raw_meta)
                && disk_satisfies(&cp_dir.join("rootfs.ext4"))
                && cp_meta.spec.vcpu_count >= spec.vcpu_count
                && cp_meta.spec.memory_mib >= spec.memory_mib
                && (block_mounts.is_empty()
                    || (cp_meta.has_placeholder_vdb && !cp_meta.has_data_disk))
            {
                return self.restore_internal(
                    id,
                    &golden_ref.source_sandbox,
                    &cp_ref,
                    Some(policy),
                    true,
                );
            }
        }

        let base_rootfs = self.resolve_base_rootfs(spec, &settings)?;
        let sandbox_dir = self
            .config
            .work_dir
            .join("sandboxes")
            .join(sanitize_component(id.as_str()));
        fs::create_dir_all(&sandbox_dir)?;

        let rootfs_path = sandbox_dir.join("rootfs.ext4");
        let machine_id_path = sandbox_dir.join("machine-id.bin");

        let golden_dir = self.golden_dir(
            &settings,
            &base_rootfs,
            spec.vcpu_count.max(1),
            spec.memory_mib.max(128),
        );

        let (managed, storage_bytes) = if self.config.golden_snapshots
            && mounts_ok
            && block_mounts_golden_compatible
            && Self::golden_is_ready(&golden_dir)
            && disk_satisfies(&golden_dir.join("rootfs.ext4"))
        {
            let clone_outcome = clone_file_cow(&golden_dir.join("rootfs.ext4"), &rootfs_path)?;
            let staged_vmstate = sandbox_dir.join("restore.vz");
            let _ = clone_file_cow(&golden_dir.join("vmstate.vz"), &staged_vmstate)?;
            fs::copy(golden_dir.join("machine-id.bin"), &machine_id_path)?;

            if let Ok(managed) = self.boot_vm_instance(
                id,
                spec,
                policy,
                &settings,
                sandbox_dir.clone(),
                rootfs_path.clone(),
                machine_id_path.clone(),
                Some(&staged_vmstate),
                None,
                None,
                false,
                true,
            ) {
                let _ = fs::remove_file(&staged_vmstate);
                (managed, clone_outcome.bytes)
            } else {
                // Golden snapshot invalidated (e.g. macOS update); remove ready
                // marker and transparently cold-boot from the base rootfs.
                let _ = fs::remove_file(golden_dir.join("ready.json"));
                let _ = fs::remove_file(&staged_vmstate);
                let _ = fs::remove_file(&machine_id_path);
                let cold_clone = clone_file_cow(&base_rootfs, &rootfs_path)?;
                let managed = self.boot_vm_instance(
                    id,
                    spec,
                    policy,
                    &settings,
                    sandbox_dir,
                    rootfs_path,
                    machine_id_path,
                    None,
                    None,
                    None,
                    false,
                    attach_placeholder_vdb,
                )?;
                (managed, cold_clone.bytes)
            }
        } else {
            let clone_outcome = clone_file_cow(&base_rootfs, &rootfs_path)?;
            if let Some(target_disk_mib) = policy.disk_size_mib {
                let report =
                    crate::storage_mounts::expand_ext4_disk_image(&rootfs_path, target_disk_mib)?;
                if report.needs_online_grow {
                    settings.boot_args = crate::storage_mounts::append_boot_args(
                        &settings.boot_args,
                        "mabox.grow_root=1",
                    );
                }
            }
            let managed = self.boot_vm_instance(
                id,
                spec,
                policy,
                &settings,
                sandbox_dir,
                rootfs_path,
                machine_id_path,
                None,
                None,
                None,
                false,
                attach_placeholder_vdb,
            )?;
            (managed, clone_outcome.bytes)
        };

        self.last_telemetry.insert(
            id.clone(),
            SandboxTelemetrySnapshot {
                proxy_egress_bytes: None,
                paused_storage_bytes: Some(storage_bytes),
            },
        );
        self.sandboxes.insert(id.clone(), managed);
        Ok(())
    }
}

impl Drop for AppleVzRuntime {
    fn drop(&mut self) {
        let ids: Vec<SandboxId> = self.sandboxes.keys().cloned().collect();
        for id in ids {
            let _ = self.destroy(&id);
        }
        let evicted_ids: Vec<SandboxId> = self.evicted.keys().cloned().collect();
        for id in evicted_ids {
            let _ = self.destroy(&id);
        }
    }
}

impl RuntimeControl for AppleVzRuntime {
    type Error = AppleVzRuntimeError;

    fn launch(&mut self, id: &SandboxId, spec: &SandboxSpec) -> Result<(), Self::Error> {
        self.launch_with_policy(id, spec, &SandboxPolicy::default())
    }

    fn launch_with_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.launch_with_policy_internal(id, spec, policy, false)
    }

    fn exec(
        &mut self,
        id: &SandboxId,
        request: &ExecRequest,
    ) -> Result<GuestExecResult, Self::Error> {
        let _ = self.ensure_slot_resident(id)?;
        let exec_handle = self.exec_handle(id)?;
        let result = exec_handle.exec(request)?;

        if let Some(sandbox) = self.sandboxes.get(id)
            && let Some(handle) = &sandbox.proxy_handle
        {
            let stats = handle.stats();
            self.last_telemetry.insert(
                id.clone(),
                SandboxTelemetrySnapshot {
                    proxy_egress_bytes: Some(stats.bytes_tx.saturating_add(stats.bytes_rx)),
                    paused_storage_bytes: None,
                },
            );
        }
        Ok(result)
    }

    fn pause(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        use mabox_core::fsm::node::InstancePausePlan;
        if self.evicted.contains_key(id) {
            return Ok(());
        }
        let sandbox = self
            .sandboxes
            .get_mut(id)
            .ok_or_else(|| AppleVzRuntimeError::NotFound(id.clone()))?;
        let plan = sandbox
            .lifecycle
            .plan_pause()
            .map_err(|_| AppleVzRuntimeError::NotFound(id.clone()))?;
        if plan == InstancePausePlan::AlreadyPausedNoOp {
            return Ok(());
        }
        if plan.should_fence_before_pause()
            && let Some(handle) = sandbox.proxy_handle.as_ref()
        {
            handle.fence();
        }
        sandbox.guest_agent.clear_pool();
        if !sandbox.slot_evicted.load(Ordering::Acquire)
            && let Err(err) = send_ctl_command(&sandbox.ctl_socket, r#"{"cmd":"pause"}"#)
        {
            // Only roll back the temporary pause fence; NEVER lift an explicit quarantine (Bug #22/#24).
            if plan.rollback_unfence_on_failure()
                && let Some(handle) = sandbox.proxy_handle.as_ref()
            {
                handle.unfence();
            }
            return Err(err);
        }
        let _ = sandbox.lifecycle.commit_paused();
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn snapshot(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        let sandbox = self
            .sandboxes
            .get(id)
            .ok_or_else(|| AppleVzRuntimeError::NotFound(id.clone()))?;
        if !sandbox.lifecycle.is_paused() {
            return Err(AppleVzRuntimeError::Control(format!(
                "sandbox {id} must be paused before snapshot"
            )));
        }
        let cp_dir = self.checkpoint_dir(id.as_str(), &checkpoint.id);
        fs::create_dir_all(&cp_dir)?;

        let vmstate_path = cp_dir.join("vmstate.vz");
        let has_vmstate = if sandbox.slot_evicted.load(Ordering::Acquire) {
            if let Some(evict_state) = &sandbox.eviction_vmstate_path
                && evict_state.is_file()
            {
                let _ = clone_file_cow(evict_state, &vmstate_path)?;
                true
            } else {
                false
            }
        } else {
            let save_cmd = serde_json::json!({
                "cmd": "save",
                "state_path": vmstate_path.display().to_string(),
            })
            .to_string();
            send_ctl_command(&sandbox.ctl_socket, &save_cmd).is_ok() && vmstate_path.is_file()
        };

        // Snapshot writable rootfs via O(1) APFS clonefile CoW (zero block copy).
        let rootfs_dst_name = if sandbox.guest_os == VzGuestOs::MacOs {
            "rootfs.img"
        } else {
            "rootfs.ext4"
        };
        let rootfs_clone = clone_file_cow(&sandbox.rootfs_path, &cp_dir.join(rootfs_dst_name))?;
        if sandbox.machine_id_path.is_file() {
            fs::copy(&sandbox.machine_id_path, cp_dir.join("machine-id.bin"))?;
        }
        let has_auxiliary_storage = if let Some(aux) = &sandbox.auxiliary_storage_path
            && aux.is_file()
        {
            let _ = clone_file_cow(aux, &cp_dir.join("aux.img"))?;
            true
        } else {
            false
        };

        // Snapshot attached `/dev/vdb` block disk via O(1) APFS clonefile CoW.
        let has_data_disk = if let Some(data_disk) = &sandbox.data_disk_path
            && data_disk.is_file()
        {
            let _ = clone_file_cow(data_disk, &cp_dir.join("data.ext4"))?;
            true
        } else {
            false
        };
        let mut snapshotted_volumes = Vec::new();
        for (idx, vol) in sandbox.volume_disks.iter().enumerate() {
            if vol.host_path.is_file() {
                let file_name = format!("vol_{idx}.img");
                let _ = clone_file_cow(&vol.host_path, &cp_dir.join(&file_name))?;
                snapshotted_volumes.push(VzSnapshottedDisk {
                    file_name,
                    mount_path: vol.mount_path.clone(),
                    read_only: vol.read_only,
                    sync_full: vol.sync_full,
                });
            }
        }

        // Preserve any zero-copy overlayfs shadow lowerdirs into the checkpoint
        // via O(1) APFS CoW so evicted/resumed/forked sandboxes keep live reads.
        let src_stage = sandbox.sandbox_dir.join("stage");
        if src_stage.is_dir() && dir_has_entries(&src_stage) {
            let cp_stage = cp_dir.join("stage");
            if cp_stage.exists() {
                let _ = fs::remove_dir_all(&cp_stage);
            }
            copy_dir_cow_with_hides(&src_stage, &cp_stage, &[])?;
        }

        let settings = self.resolve_vz_settings(&sandbox.policy, &sandbox.spec);

        // Strip secret placeholders/values from checkpoint metadata; secrets are
        // always re-bound fresh on restore/fork.
        let mut sanitized_policy = sandbox.policy.clone();
        sanitized_policy.ensure_secret_placeholders();
        let meta = VzCheckpointMetadata {
            spec: PersistedVzSpec {
                image_ref: sandbox.spec.image_ref.clone(),
                vcpu_count: sandbox.spec.vcpu_count,
                memory_mib: sandbox.spec.memory_mib,
            },
            policy: sanitized_policy,
            guest_os: sandbox.guest_os,
            has_vmstate,
            has_data_disk,
            volume_disks: snapshotted_volumes,
            has_placeholder_vdb: !has_data_disk && sandbox.has_placeholder_vdb,
            has_auxiliary_storage,
            hardware_model_path: sandbox
                .hardware_model_path
                .as_ref()
                .map(|p| p.display().to_string()),
            host_shares: sandbox.host_shares.clone(),
            arch: env::consts::ARCH.to_owned(),
            kernel_fingerprint: if sandbox.guest_os == VzGuestOs::MacOs {
                String::new()
            } else {
                file_fingerprint(&settings.kernel_image)
            },
            snapshot_kind: mabox_core::CheckpointKind::FullMemoryAndDisk,
            metadata: std::collections::BTreeMap::new(),
        };
        let meta_bytes = serde_json::to_vec_pretty(&meta).map_err(|error| {
            AppleVzRuntimeError::Control(format!(
                "failed to serialize checkpoint metadata: {error}"
            ))
        })?;
        fs::write(cp_dir.join("checkpoint.json"), meta_bytes)?;

        let vmstate_bytes = fs::metadata(&vmstate_path).map_or(0, |m| m.len());
        let mut egress_bytes = None;
        if settings.evict_on_pause
            && has_vmstate
            && let Some(mut evicted_vm) = self.sandboxes.remove(id)
        {
            if let Some(handle) = &evicted_vm.proxy_handle {
                let stats = handle.stats();
                egress_bytes = Some(stats.bytes_tx.saturating_add(stats.bytes_rx));
            }
            let sandbox_dir = evicted_vm.sandbox_dir.clone();
            let policy = evicted_vm.policy.clone();
            if evicted_vm.guest_os == VzGuestOs::MacOs {
                self.config.macos_slot_coordinator.release_slot(id);
            }
            stop_managed_vm(&mut evicted_vm);
            remove_dir_async(&self.config.work_dir, &sandbox_dir);
            self.evicted.insert(
                id.clone(),
                EvictedVzSandbox {
                    checkpoint_id: checkpoint.id.clone(),
                    policy,
                    sandbox_dir,
                },
            );
        }

        self.last_telemetry.insert(
            id.clone(),
            SandboxTelemetrySnapshot {
                proxy_egress_bytes: egress_bytes,
                paused_storage_bytes: Some(rootfs_clone.bytes.saturating_add(vmstate_bytes)),
            },
        );
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn live_disk_snapshot(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        metadata: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), Self::Error> {
        let sandbox = self
            .sandboxes
            .get(id)
            .ok_or_else(|| AppleVzRuntimeError::NotFound(id.clone()))?;
        if !matches!(
            sandbox.lifecycle,
            mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen
                | mabox_core::fsm::node::RuntimeInstancePhase::RunningQuarantined
        ) {
            return Err(AppleVzRuntimeError::Control(format!(
                "sandbox {id} must be Running for live_disk_snapshot (phase={:?})",
                sandbox.lifecycle
            )));
        }
        // Non-negotiable invariant: NEVER pause VM, NEVER call `save`, NEVER fence egress.
        let cp_dir = self.checkpoint_dir(id.as_str(), &checkpoint.id);
        fs::create_dir_all(&cp_dir)?;
        let rootfs_dst_name = if sandbox.guest_os == VzGuestOs::MacOs {
            "rootfs.img"
        } else {
            "rootfs.ext4"
        };
        let rootfs_clone = clone_file_cow(&sandbox.rootfs_path, &cp_dir.join(rootfs_dst_name))?;
        if sandbox.machine_id_path.is_file() {
            fs::copy(&sandbox.machine_id_path, cp_dir.join("machine-id.bin"))?;
        }
        let has_auxiliary_storage = if let Some(aux) = &sandbox.auxiliary_storage_path
            && aux.is_file()
        {
            let _ = clone_file_cow(aux, &cp_dir.join("aux.img"))?;
            true
        } else {
            false
        };
        let has_data_disk = if let Some(data_disk) = &sandbox.data_disk_path
            && data_disk.is_file()
        {
            let _ = clone_file_cow(data_disk, &cp_dir.join("data.ext4"))?;
            true
        } else {
            false
        };
        let mut snapshotted_volumes = Vec::new();
        for (idx, vol) in sandbox.volume_disks.iter().enumerate() {
            if vol.host_path.is_file() {
                let file_name = format!("vol_{idx}.img");
                let _ = clone_file_cow(&vol.host_path, &cp_dir.join(&file_name))?;
                snapshotted_volumes.push(VzSnapshottedDisk {
                    file_name,
                    mount_path: vol.mount_path.clone(),
                    read_only: vol.read_only,
                    sync_full: vol.sync_full,
                });
            }
        }
        let src_stage = sandbox.sandbox_dir.join("stage");
        if src_stage.is_dir() && dir_has_entries(&src_stage) {
            let cp_stage = cp_dir.join("stage");
            if cp_stage.exists() {
                let _ = fs::remove_dir_all(&cp_stage);
            }
            copy_dir_cow_with_hides(&src_stage, &cp_stage, &[])?;
        }
        let settings = self.resolve_vz_settings(&sandbox.policy, &sandbox.spec);
        let mut sanitized_policy = sandbox.policy.clone();
        sanitized_policy.ensure_secret_placeholders();
        let meta = VzCheckpointMetadata {
            spec: PersistedVzSpec {
                image_ref: sandbox.spec.image_ref.clone(),
                vcpu_count: sandbox.spec.vcpu_count,
                memory_mib: sandbox.spec.memory_mib,
            },
            policy: sanitized_policy,
            guest_os: sandbox.guest_os,
            has_vmstate: false,
            has_data_disk,
            volume_disks: snapshotted_volumes,
            has_placeholder_vdb: !has_data_disk && sandbox.has_placeholder_vdb,
            has_auxiliary_storage,
            hardware_model_path: sandbox
                .hardware_model_path
                .as_ref()
                .map(|p| p.display().to_string()),
            host_shares: sandbox.host_shares.clone(),
            arch: env::consts::ARCH.to_owned(),
            kernel_fingerprint: if sandbox.guest_os == VzGuestOs::MacOs {
                String::new()
            } else {
                file_fingerprint(&settings.kernel_image)
            },
            snapshot_kind: mabox_core::CheckpointKind::DiskOnly,
            metadata: metadata.clone(),
        };
        let meta_bytes = serde_json::to_vec_pretty(&meta).map_err(|error| {
            AppleVzRuntimeError::Control(format!(
                "failed to serialize checkpoint metadata: {error}"
            ))
        })?;
        fs::write(cp_dir.join("checkpoint.json"), meta_bytes)?;
        let egress_bytes = sandbox.proxy_handle.as_ref().map(|handle| {
            let stats = handle.stats();
            stats.bytes_tx.saturating_add(stats.bytes_rx)
        });
        self.last_telemetry.insert(
            id.clone(),
            SandboxTelemetrySnapshot {
                proxy_egress_bytes: egress_bytes,
                paused_storage_bytes: Some(rootfs_clone.bytes),
            },
        );
        Ok(())
    }

    fn restore(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        let source = checkpoint
            .source_sandbox
            .as_deref()
            .unwrap_or_else(|| id.as_str());
        self.restore_internal(id, source, checkpoint, None, false)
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
        self.restore_internal(id, source, checkpoint, Some(policy), false)
    }

    fn restore_from(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
    ) -> Result<(), Self::Error> {
        self.restore_internal(id, source_sandbox, checkpoint, None, false)
    }

    fn restore_from_with_policy(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.restore_internal(id, source_sandbox, checkpoint, Some(policy), false)
    }

    fn resume(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        if let Some(evicted) = self.evicted.remove(id) {
            let checkpoint = CheckpointRef::new(evicted.checkpoint_id.clone());
            if let Err(error) =
                self.restore_internal(id, id.as_str(), &checkpoint, Some(&evicted.policy), false)
            {
                self.evicted.insert(id.clone(), evicted);
                return Err(error);
            }
            return Ok(());
        }
        let was_slot_evicted = {
            let sandbox = self
                .sandboxes
                .get(id)
                .ok_or_else(|| AppleVzRuntimeError::NotFound(id.clone()))?;
            if !sandbox.lifecycle.is_paused() && !sandbox.slot_evicted.load(Ordering::Acquire) {
                return Ok(());
            }
            sandbox.slot_evicted.load(Ordering::Acquire)
        };
        if was_slot_evicted {
            let _ = self.ensure_slot_resident_inner(id, true)?;
            if let Some(sandbox) = self.sandboxes.get_mut(id) {
                if let Some(handle) = sandbox.proxy_handle.as_ref() {
                    handle.unfence();
                }
                let _ = sandbox.lifecycle.commit_resumed(true);
            }
            return Ok(());
        }
        let sandbox = self
            .sandboxes
            .get_mut(id)
            .ok_or_else(|| AppleVzRuntimeError::NotFound(id.clone()))?;
        send_ctl_command(&sandbox.ctl_socket, r#"{"cmd":"resume"}"#)?;
        if let Some(handle) = sandbox.proxy_handle.as_ref() {
            handle.unfence();
        }
        let _ = sandbox.lifecycle.commit_resumed(true);
        Ok(())
    }

    fn destroy(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        self.config.macos_slot_coordinator.release_slot(id);
        if let Some(evicted) = self.evicted.remove(id) {
            remove_dir_async(&self.config.work_dir, &evicted.sandbox_dir);
            return Ok(());
        }
        let Some(mut sandbox) = self.sandboxes.remove(id) else {
            return Ok(());
        };
        // Flush & cleanly unmount persistent volumes inside the Linux guest before
        // tearing down the VM so ext4/xfs journals commit cleanly to the backing `.img`.
        if let Some(cmd) = build_vz_destroy_volume_unmount_cmd(
            sandbox.guest_os,
            sandbox.lifecycle.is_paused(),
            &sandbox.volume_disks,
        ) {
            let _ = sandbox
                .guest_agent
                .clone()
                .with_boot_ready_window(Duration::ZERO)
                .with_timeout(Duration::from_secs(2))
                .exec_with_options(
                    0,
                    "/bin/sh",
                    vec!["-c".to_owned(), cmd],
                    None,
                    BTreeMap::new(),
                    Some(2_000),
                );
        }
        sandbox.lifecycle.mark_destroyed();
        if let Some(handle) = &sandbox.proxy_handle {
            handle.fence();
            let stats = handle.stats();
            self.last_telemetry.insert(
                id.clone(),
                SandboxTelemetrySnapshot {
                    proxy_egress_bytes: Some(stats.bytes_tx.saturating_add(stats.bytes_rx)),
                    paused_storage_bytes: None,
                },
            );
        }
        let sandbox_dir = sandbox.sandbox_dir.clone();
        stop_managed_vm(&mut sandbox);
        remove_dir_async(&self.config.work_dir, &sandbox_dir);
        Ok(())
    }

    fn fence_egress(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        if let Some(sandbox) = self.sandboxes.get_mut(id) {
            if let Some(handle) = sandbox.proxy_handle.as_ref() {
                handle.fence();
            }
            let _ = sandbox.lifecycle.commit_quarantine_fence();
        }
        Ok(())
    }

    fn is_egress_fenced(&self, id: &SandboxId) -> bool {
        self.sandboxes.get(id).is_some_and(|sandbox| {
            sandbox.lifecycle.is_egress_fenced()
                || sandbox
                    .proxy_handle
                    .as_ref()
                    .is_some_and(ProxyServerHandle::is_fenced)
        })
    }
}

fn stop_managed_vm(sandbox: &mut ManagedVzSandbox) {
    if let Some(mut handle) = sandbox.proxy_handle.take() {
        handle.shutdown();
    }
    let _ = send_ctl_command(&sandbox.ctl_socket, r#"{"cmd":"stop"}"#);
    // Close the watchdog stdin pipe after the graceful stop RPC so that even
    // if the control socket was unreachable, the helper tears down immediately.
    drop(sandbox.parent_stdin.take());
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match sandbox.child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(1));
            }
            _ => {
                let _ = sandbox.child.kill();
                let _ = sandbox.child.wait();
                break;
            }
        }
    }
    let _ = fs::remove_dir_all(&sandbox.sock_dir);
}

struct PreparedVzMounts {
    shares: Vec<VzShareConfig>,
    shadow_copies: Vec<(usize, String, bool)>,
    direct_stage_shadow: bool,
    extra_disks: Vec<VzExtraDiskConfig>,
    block_mounts: Vec<VzBlockMount>,
    data_disk_path: Option<PathBuf>,
    shared_posix_lease: Option<SharedPosixSandboxLease>,
    volume_disks: Vec<VzAttachedVolumeDisk>,
}

fn build_vz_override_block_mounts(
    override_data_disk: Option<&PathBuf>,
    override_volume_disks: &[VzAttachedVolumeDisk],
    policy: &SandboxPolicy,
    skip_mounts: bool,
) -> (Vec<VzExtraDiskConfig>, Vec<VzBlockMount>) {
    let mut extra_disks = Vec::new();
    let mut block_mounts = Vec::new();
    if let Some(disk_path) = override_data_disk {
        extra_disks.push(VzExtraDiskConfig {
            path: disk_path.display().to_string(),
            read_only: false,
            sync_full: false,
        });
        if !skip_mounts
            && let Some(block_mount) = policy.mounts.iter().find(|m| m.kind == MountKind::Block)
        {
            let ro = block_mount.read_only || block_mount.write_mode == MountWriteMode::ReadOnly;
            block_mounts.push(VzBlockMount {
                block_idx: 0,
                mount_path: block_mount.mount_path.clone(),
                read_only: ro,
                is_persistent_volume: false,
            });
        }
    }
    for vol in override_volume_disks {
        let block_idx = extra_disks.len();
        extra_disks.push(VzExtraDiskConfig {
            path: vol.host_path.display().to_string(),
            read_only: vol.read_only,
            sync_full: vol.sync_full,
        });
        if !skip_mounts {
            block_mounts.push(VzBlockMount {
                block_idx,
                mount_path: vol.mount_path.clone(),
                read_only: vol.read_only,
                is_persistent_volume: true,
            });
        }
    }
    (extra_disks, block_mounts)
}

#[must_use]
fn should_start_vz_oci_service(
    guest_os: VzGuestOs,
    skip_mounts: bool,
    policy: &SandboxPolicy,
) -> bool {
    guest_os == VzGuestOs::Linux && !skip_mounts && crate::policy_requests_oci_service(policy)
}

#[must_use]
fn should_use_vz_policy_mounts_on_restore(
    mount_policy_additions: bool,
    has_data_disk: bool,
    restored_volume_count: usize,
    host_shares_len: usize,
) -> bool {
    mount_policy_additions && !has_data_disk && restored_volume_count == 0 && host_shares_len <= 1
}

#[allow(clippy::too_many_arguments)]
fn materialize_restored_vz_volume_disks(
    cp_dir: &Path,
    sandbox_dir: &Path,
    volumes_root: &Path,
    policy: &SandboxPolicy,
    volume_disks: &[VzSnapshottedDisk],
    target_sandbox: &str,
    source_sandbox: &str,
) -> Result<Vec<VzAttachedVolumeDisk>, AppleVzRuntimeError> {
    let is_fork = target_sandbox != source_sandbox;
    let tenant = policy
        .labels
        .get("mabox.tenant")
        .map_or("default", String::as_str);
    let mut restored_volume_disks = Vec::new();
    for (idx, snap_disk) in volume_disks.iter().enumerate() {
        let cp_vol = cp_dir.join(&snap_disk.file_name);
        let matching_policy_vol = policy
            .mounts
            .iter()
            .filter(|m| m.kind == MountKind::Volume)
            .nth(idx);
        let resolved_backing = matching_policy_vol
            .and_then(|m| m.volume.as_ref())
            .and_then(|vol_cfg| {
                let st =
                    crate::storage_mounts::sanitize_volume_path_segment(tenant, "tenant").ok()?;
                let sv = crate::storage_mounts::sanitize_volume_path_segment(
                    &vol_cfg.volume_id,
                    "volume_id",
                )
                .ok()?;
                Some(
                    crate::storage_mounts::resolve_persistent_volume_backing_path(
                        volumes_root,
                        &st,
                        &sv,
                    ),
                )
            });
        let dst_path = match resolved_backing {
            Some(live_path) if !is_fork => {
                if live_path.is_file() {
                    live_path
                } else if cp_vol.is_file() {
                    if let Some(parent) = live_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let _ = clone_file_cow(&cp_vol, &live_path)?;
                    live_path
                } else {
                    continue;
                }
            }
            _ if !cp_vol.is_file() => continue,
            Some(forked_path) if !forked_path.exists() => {
                if let Some(parent) = forked_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let _ = clone_file_cow(&cp_vol, &forked_path)?;
                forked_path
            }
            _ => {
                let local_fork = sandbox_dir.join(format!("forked_vol_{idx}.img"));
                let _ = clone_file_cow(&cp_vol, &local_fork)?;
                local_fork
            }
        };
        restored_volume_disks.push(VzAttachedVolumeDisk {
            host_path: dst_path,
            mount_path: snap_disk.mount_path.clone(),
            read_only: snap_disk.read_only,
            sync_full: snap_disk.sync_full,
        });
    }
    Ok(restored_volume_disks)
}

#[must_use]
fn build_vz_destroy_volume_unmount_cmd(
    guest_os: VzGuestOs,
    is_paused: bool,
    volume_disks: &[VzAttachedVolumeDisk],
) -> Option<String> {
    if guest_os != VzGuestOs::Linux || is_paused || volume_disks.is_empty() {
        return None;
    }
    let mut umount_cmds = vec!["sync".to_owned()];
    for vol in volume_disks {
        let mp = shell_single_quote(&vol.mount_path);
        umount_cmds.push(format!("(umount {mp} || mount -o remount,ro {mp} || true)"));
    }
    umount_cmds.push("sync".to_owned());
    Some(umount_cmds.join("; "))
}

fn ensure_sparse_file(path: &Path, size_bytes: u64) -> io::Result<()> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)?;
    file.set_len(size_bytes)
}

#[allow(clippy::too_many_lines)]
fn build_guest_mount_script(
    policy: &SandboxPolicy,
    shadow_copies: &[(usize, String, bool)],
    direct_stage_shadow: bool,
    block_mounts: &[VzBlockMount],
    enable_rosetta: bool,
) -> Option<String> {
    let mut script_lines = Vec::new();
    for (idx, mount) in policy.mounts.iter().enumerate() {
        match mount.kind {
            MountKind::Memory => {
                let mp = shell_single_quote(&mount.mount_path);
                script_lines.push(format!("mkdir -p {mp} && mount -t tmpfs tmpfs {mp}"));
            }
            MountKind::HostPath => {
                let mp = shell_single_quote(&mount.mount_path);
                let tag = format!("mabox_m{idx}");
                let opts = if mount.read_only || mount.write_mode == MountWriteMode::ReadOnly {
                    "-o ro"
                } else {
                    ""
                };
                script_lines.push(format!(
                    "mkdir -p {mp} && mount -t virtiofs {opts} {tag} {mp}"
                ));
            }
            MountKind::Volume => {
                if mount
                    .volume
                    .as_ref()
                    .is_some_and(mabox_control::is_colocated_shared_posix_mount)
                {
                    let mp = shell_single_quote(&mount.mount_path);
                    let tag = format!("mabox_m{idx}");
                    let opts = if mount.read_only || mount.write_mode == MountWriteMode::ReadOnly {
                        "-o ro"
                    } else {
                        ""
                    };
                    script_lines.push(format!(
                        "mkdir -p {mp} && mount -t virtiofs {opts} {tag} {mp}"
                    ));
                }
            }
            MountKind::Shadow
            | MountKind::Block
            | MountKind::ObjectStore
            | MountKind::OciImage
            | MountKind::VirtualFs => {}
        }
    }
    if !shadow_copies.is_empty() {
        script_lines.push(format!(
            "mkdir -p {STAGE_GUEST_DIR} && (grep -q ' {STAGE_GUEST_DIR} ' /proc/mounts || mount -t virtiofs -o ro {STAGE_MOUNT_TAG} {STAGE_GUEST_DIR})"
        ));
        for (idx, mount_path, read_only) in shadow_copies {
            let mp = shell_single_quote(mount_path);
            let lower = if direct_stage_shadow {
                STAGE_GUEST_DIR.to_owned()
            } else {
                format!("{STAGE_GUEST_DIR}/shadow_{idx}")
            };
            let upper = format!("/var/mabox/ovl/{idx}/upper");
            let work = format!("/var/mabox/ovl/{idx}/work");
            let ovl_ro = if *read_only {
                format!(" && mount -o remount,ro {mp}")
            } else {
                String::new()
            };
            let copy_ro = if *read_only {
                format!(" && chmod -R a-w {mp}")
            } else {
                String::new()
            };
            // O(1) zero-copy overlayfs backed by the read-only VirtioFS APFS CoW
            // lowerdir. Prefer `redirect_dir=on` so renaming directories on the
            // read-only lowerdir stays O(1) (on-demand CoW instead of EXDEV
            // recursive copy-up), with automatic fallback for older kernels or
            // kernels lacking the `overlay` module.
            script_lines.push(format!(
                "mkdir -p {mp} {upper} {work} && ((mount -t overlay overlay -o lowerdir={lower},upperdir={upper},workdir={work},redirect_dir=on {mp}{ovl_ro}) || (mount -t overlay overlay -o lowerdir={lower},upperdir={upper},workdir={work} {mp}{ovl_ro}) || (cp -a {lower}/. {mp}/{copy_ro}))"
            ));
        }
    }
    for bm in block_mounts {
        let dev_letter = char::from(b'b'.saturating_add(u8::try_from(bm.block_idx).unwrap_or(0)));
        let dev = format!("/dev/vd{dev_letter}");
        // Invalidate any stale sector-0 cache left over from the blank golden
        // snapshot placeholder before mounting the real ext4/xfs disk.
        script_lines.push(format!(
            "(blockdev --flushbufs {dev} 2>/dev/null || true) && (echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true)"
        ));
        if !bm.mount_path.starts_with("/dev/") {
            let mp = shell_single_quote(&bm.mount_path);
            if bm.is_persistent_volume {
                let ext4_opts = if bm.read_only {
                    "ro,noatime,nodiratime"
                } else {
                    "noatime,nodiratime"
                };
                let xfs_opts = if bm.read_only {
                    "ro,noatime"
                } else {
                    "noatime"
                };
                // On macOS hosts lacking Homebrew `e2fsprogs`, the host creates a
                // sparse backing file and lets the Linux guest format it on first mount.
                // Delegate the blank-disk format permission to the verified pure FSM
                // (`INV-S30`, `HW-240-VZ-2`): always try mounting first so an existing
                // filesystem is never reformatted; only emit `mkfs.ext4` fallback when
                // the pure FSM authorizes `FormatBlankExt4AndMount` and `blkid` is empty.
                let blank_fallback =
                    mabox_core::fsm::local_volume_container::evaluate_block_volume_mount_action(
                        bm.read_only,
                        false,
                        false,
                    );
                match blank_fallback {
                    mabox_core::fsm::local_volume_container::BlockVolumeMountAction::FormatBlankExt4AndMount => {
                        script_lines.push(format!(
                            "mkdir -p {mp} && (mount -t ext4 -o {ext4_opts} {dev} {mp} 2>/dev/null || mount -t xfs -o {xfs_opts} {dev} {mp} 2>/dev/null || (([ -z \"$(blkid {dev} 2>/dev/null)\" ] && (mkfs.ext4 -F -q -L mabox-vol {dev} || /sbin/mkfs.ext4 -F -q -L mabox-vol {dev} || mke2fs -t ext4 -F -q -L mabox-vol {dev})) && mount -t ext4 -o {ext4_opts} {dev} {mp}))"
                        ));
                    }
                    _ => {
                        script_lines.push(format!(
                            "mkdir -p {mp} && (mount -t ext4 -o {ext4_opts} {dev} {mp} || mount -t xfs -o {xfs_opts} {dev} {mp})"
                        ));
                    }
                }
            } else {
                let opts = if bm.read_only {
                    "ro,noatime,nodiratime"
                } else {
                    "noatime,nodiratime"
                };
                script_lines.push(format!(
                    "mkdir -p {mp} && mount -t ext4 -o {opts} {dev} {mp}"
                ));
            }
        }
    }
    if enable_rosetta {
        // Best-effort Rosetta 2 Linux x86_64 binfmt_misc registration; never
        // fails boot on hosts without Rosetta installed.
        script_lines.push(
            "(mkdir -p /mnt/rosetta && (grep -q ' /mnt/rosetta ' /proc/mounts || mount -t virtiofs -o ro rosetta /mnt/rosetta) && [ -x /mnt/rosetta/rosetta ] && (mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc 2>/dev/null || true) && ([ -e /proc/sys/fs/binfmt_misc/rosetta ] || printf '%s' ':rosetta:M::\\x7fELF\\x02\\x01\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x02\\x00\\x3e\\x00:\\xff\\xff\\xff\\xff\\xff\\xfe\\xfe\\x00\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xfe\\xff\\xff\\xff:/mnt/rosetta/rosetta:CF' > /proc/sys/fs/binfmt_misc/register)) || true".to_owned(),
        );
    }
    if script_lines.is_empty() {
        None
    } else {
        // Sync guest UTC wall clock (+1s buffer to prevent Racy-Git same-second
        // stat invalidation after Golden Snapshot restore).
        let host_secs = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs().saturating_add(1));
        if host_secs > 1 {
            script_lines.insert(
                0,
                format!("(date -u -s \"@{host_secs}\" >/dev/null 2>&1 || true)"),
            );
        }
        Some(script_lines.join(" && "))
    }
}

fn collect_existing_shadow_mounts(
    stage_dir: &Path,
    policy: &SandboxPolicy,
) -> Vec<(usize, String, bool)> {
    policy
        .mounts
        .iter()
        .enumerate()
        .filter_map(|(idx, mount)| {
            if mount.kind != MountKind::Shadow {
                return None;
            }
            if !stage_dir.join(format!("shadow_{idx}")).is_dir() {
                return None;
            }
            let read_only = mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
            Some((idx, mount.mount_path.clone(), read_only))
        })
        .collect()
}

fn dir_has_entries(dir: &Path) -> bool {
    fs::read_dir(dir)
        .ok()
        .and_then(|mut iter| iter.next())
        .is_some()
}

fn file_fingerprint(path: &Path) -> String {
    let mut sig = String::new();
    append_file_sig(&mut sig, path);
    fnv1a_hex(sig.as_bytes())
}

fn append_file_sig(out: &mut String, path: &Path) {
    out.push_str(&path.display().to_string());
    out.push(':');
    if let Ok(meta) = fs::metadata(path) {
        out.push_str(&meta.len().to_string());
        out.push(':');
        if let Ok(modified) = meta.modified()
            && let Ok(dur) = modified.duration_since(UNIX_EPOCH)
        {
            out.push_str(&dur.as_secs().to_string());
        }
    }
    out.push(';');
}

fn send_ctl_command(ctl_socket: &Path, json_line: &str) -> Result<VzCtlReply, AppleVzRuntimeError> {
    #[cfg(unix)]
    {
        let mut stream = std::os::unix::net::UnixStream::connect(ctl_socket)?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        stream.write_all(json_line.as_bytes())?;
        stream.write_all(b"\n")?;
        stream.flush()?;
        let mut line = String::new();
        let mut reader = BufReader::new(stream);
        reader.read_line(&mut line)?;
        let reply: VzCtlReply = serde_json::from_str(line.trim()).map_err(|error| {
            AppleVzRuntimeError::Control(format!("invalid helper reply {:?}: {error}", line.trim()))
        })?;
        if reply.ok {
            Ok(reply)
        } else {
            Err(AppleVzRuntimeError::Control(
                reply
                    .error
                    .unwrap_or_else(|| "helper command rejected".to_owned()),
            ))
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (ctl_socket, json_line);
        Err(AppleVzRuntimeError::Unsupported(
            "Apple VZ control socket requires Unix".to_owned(),
        ))
    }
}

fn wait_for_ctl_socket(
    ctl_socket: &Path,
    child: &mut Child,
    sandbox_dir: &Path,
    timeout: Duration,
) -> Result<(), AppleVzRuntimeError> {
    let deadline = Instant::now() + timeout;
    let mut backoff = POLL_BACKOFF_INITIAL;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            let stderr =
                fs::read_to_string(sandbox_dir.join("helper-stderr.log")).unwrap_or_default();
            return Err(AppleVzRuntimeError::Control(format!(
                "mabox-vz-helper exited early with status {status}: {}",
                stderr.trim()
            )));
        }
        if ctl_socket.exists() && send_ctl_command(ctl_socket, r#"{"cmd":"status"}"#).is_ok() {
            return Ok(());
        }
        thread::sleep(backoff);
        backoff = (backoff * 2).min(POLL_BACKOFF_MAX);
    }
    let stderr = fs::read_to_string(sandbox_dir.join("helper-stderr.log")).unwrap_or_default();
    Err(AppleVzRuntimeError::Control(format!(
        "timed out waiting for mabox-vz-helper control socket {}: {}",
        ctl_socket.display(),
        stderr.trim()
    )))
}

fn wait_for_guest_agent(
    vsock_socket: &Path,
    child: &mut Child,
    sandbox_dir: &Path,
    timeout: Duration,
) -> Result<(), AppleVzRuntimeError> {
    let deadline = Instant::now() + timeout;
    let mut backoff = POLL_BACKOFF_INITIAL;
    let mut seq = 1_u64;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            let stderr =
                fs::read_to_string(sandbox_dir.join("helper-stderr.log")).unwrap_or_default();
            return Err(AppleVzRuntimeError::Control(format!(
                "mabox-vz-helper exited before guest agent became ready ({status}): {}",
                stderr.trim()
            )));
        }
        let client = GuestAgentClient::new(vsock_socket, GUEST_AGENT_PORT)
            .with_timeout(Duration::from_secs(2));
        if client.stat_path(seq, "/").is_ok() {
            return Ok(());
        }
        seq = seq.saturating_add(1);
        thread::sleep(backoff);
        backoff = (backoff * 2).min(POLL_BACKOFF_MAX);
    }
    let console = fs::read_to_string(sandbox_dir.join("console.log")).unwrap_or_default();
    let tail: String = console
        .lines()
        .rev()
        .take(20)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n");
    Err(AppleVzRuntimeError::Control(format!(
        "timed out waiting for guest agent over vsock port {GUEST_AGENT_PORT}; console tail:\n{tail}"
    )))
}

fn short_socket_dir(id: &SandboxId) -> PathBuf {
    let hash = fnv1a_hex(format!("{}-{}", std::process::id(), id.as_str()).as_bytes());
    let base = if cfg!(target_os = "macos") {
        PathBuf::from("/tmp")
    } else {
        env::temp_dir()
    };
    base.join(format!("mbx-vz-{}", &hash[..12]))
}

fn fnv1a_hex(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn sanitize_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "sandbox".to_owned()
    } else {
        out
    }
}

fn shell_single_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

struct VzTrashPool {
    queue: Mutex<VecDeque<PathBuf>>,
    ready: Condvar,
}

fn vz_trash_pool() -> &'static Arc<VzTrashPool> {
    static POOL: OnceLock<Arc<VzTrashPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        let pool = Arc::new(VzTrashPool {
            queue: Mutex::new(VecDeque::new()),
            ready: Condvar::new(),
        });
        // Bounded 2-worker background cleaner prevents thread storms on burst
        // sandbox teardowns while keeping `destroy()`/`pause()` O(1) rename.
        for idx in 0..2_usize {
            let worker_pool = Arc::clone(&pool);
            let _ = thread::Builder::new()
                .name(format!("mabox-vz-trash-{idx}"))
                .spawn(move || {
                    loop {
                        let next = {
                            let mut q = worker_pool
                                .queue
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            while q.is_empty() {
                                q = worker_pool
                                    .ready
                                    .wait(q)
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                            }
                            q.pop_front()
                        };
                        if let Some(dir) = next {
                            let _ = fs::remove_dir_all(&dir);
                        }
                    }
                });
        }
        pool
    })
}

fn remove_dir_async(work_dir: &Path, target: &Path) {
    static TRASH_SEQ: AtomicU64 = AtomicU64::new(1);
    if !target.exists() {
        return;
    }
    let trash_root = work_dir.join(".trash");
    if fs::create_dir_all(&trash_root).is_ok() {
        let name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("sandbox");
        let stamp = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TRASH_SEQ.fetch_add(1, Ordering::Relaxed);
        let trashed = trash_root.join(format!("{name}-{}-{stamp}-{seq}", std::process::id()));
        if fs::rename(target, &trashed).is_ok() {
            let pool = vz_trash_pool();
            let mut q = pool
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            q.push_back(trashed);
            drop(q);
            pool.ready.notify_one();
            return;
        }
    }
    let _ = fs::remove_dir_all(target);
}

fn copy_dir_cow_with_hides(
    src: &Path,
    dst: &Path,
    hide_paths: &[String],
) -> Result<(), AppleVzRuntimeError> {
    let normalized_hides: Vec<PathBuf> = hide_paths
        .iter()
        .map(|raw| normalize_relative_hide_path(raw))
        .collect::<Result<_, _>>()?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if dst.exists() {
        let _ = fs::remove_dir_all(dst);
    }
    // Fast path: O(1) directory-level APFS clonefile(2), then strip the
    // normalized hidden paths directly without traversing unchanged subtrees.
    if mabox_storage::try_clone_dir_cow(src, dst).is_ok() {
        for hide in &normalized_hides {
            if !all_parents_are_real_dirs(dst, hide) {
                continue;
            }
            let target = dst.join(hide);
            if let Ok(meta) = fs::symlink_metadata(&target) {
                if meta.is_dir() {
                    let _ = fs::remove_dir_all(&target);
                } else {
                    let _ = fs::remove_file(&target);
                }
            }
        }
        return Ok(());
    }
    copy_dir_recursive(src, dst, Path::new(""), &normalized_hides)
}

fn all_parents_are_real_dirs(root: &Path, rel: &Path) -> bool {
    let mut cur = root.to_path_buf();
    let Some(parent) = rel.parent() else {
        return true;
    };
    for comp in parent.components() {
        cur.push(comp);
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return false;
        };
        if !meta.file_type().is_dir() {
            return false;
        }
    }
    true
}

fn normalize_relative_hide_path(raw: &str) -> Result<PathBuf, AppleVzRuntimeError> {
    let trimmed = raw.trim().trim_start_matches("./").trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(AppleVzRuntimeError::Policy(
            "hide_paths entry must not be empty".to_owned(),
        ));
    }
    let path = Path::new(trimmed);
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(AppleVzRuntimeError::Policy(format!(
                    "hide_paths entry {raw:?} must be a safe relative path"
                )));
            }
        }
    }
    Ok(normalized)
}

fn is_hidden_path(rel: &Path, hides: &[PathBuf]) -> bool {
    hides
        .iter()
        .any(|hide| rel == hide || rel.starts_with(hide))
}

fn copy_dir_recursive(
    src_root: &Path,
    dst_root: &Path,
    rel: &Path,
    hides: &[PathBuf],
) -> Result<(), AppleVzRuntimeError> {
    let src_dir = if rel.as_os_str().is_empty() {
        src_root.to_path_buf()
    } else {
        src_root.join(rel)
    };
    let dst_dir = if rel.as_os_str().is_empty() {
        dst_root.to_path_buf()
    } else {
        dst_root.join(rel)
    };
    fs::create_dir_all(&dst_dir)?;
    let canonical_src_root = fs::canonicalize(src_root).ok();
    for entry in fs::read_dir(&src_dir)? {
        let entry = entry?;
        let child_rel = rel.join(entry.file_name());
        if is_hidden_path(&child_rel, hides) {
            continue;
        }
        let src_path = entry.path();
        let meta = fs::symlink_metadata(&src_path)?;
        let dst_path = dst_root.join(&child_rel);
        if meta.file_type().is_symlink() {
            // Preserve symlinks verbatim (e.g., pnpm 12 global virtual store
            // symlinks), while still blocking symlinks targeting hidden paths.
            if let Some(root_canon) = &canonical_src_root
                && let Ok(target_canon) = fs::canonicalize(&src_path)
                && let Ok(target_rel) = target_canon.strip_prefix(root_canon)
                && is_hidden_path(target_rel, hides)
            {
                continue;
            }
            let target = fs::read_link(&src_path)?;
            #[cfg(unix)]
            {
                if dst_path.symlink_metadata().is_ok() {
                    let _ = fs::remove_file(&dst_path);
                }
                std::os::unix::fs::symlink(&target, &dst_path)?;
            }
            #[cfg(not(unix))]
            {
                let _ = target;
            }
        } else if meta.is_dir() {
            copy_dir_recursive(src_root, dst_root, &child_rel, hides)?;
        } else if meta.is_file() {
            let _ = clone_file_cow(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn vz_mesh_vsock_port_for_policy(policy: &SandboxPolicy) -> Option<u32> {
    policy
        .network
        .private_network_id
        .as_ref()
        .map(|_| mabox_protocol::HOST_MESH_VSOCK_PORT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    fn temp_dir(prefix: &str) -> PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = env::temp_dir().join(format!(
            "mabox-vz-test-{prefix}-{}-{stamp}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn shadow_cow_copy_strips_hidden_files_and_rejects_traversal() {
        let root = temp_dir("shadow");
        let src = root.join("src");
        let dst = root.join("dst");
        fs::create_dir_all(src.join(".git/hooks")).expect("mkdir hooks");
        fs::write(src.join(".env"), "SECRET=1\n").expect("write env");
        fs::write(src.join(".git/hooks/pre-commit"), "echo hook\n").expect("write hook");
        fs::write(src.join("main.rs"), "fn main() {}\n").expect("write main");

        copy_dir_cow_with_hides(&src, &dst, &[".env".to_owned(), ".git/hooks".to_owned()])
            .expect("shadow cow copy");

        assert!(!dst.join(".env").exists());
        assert!(!dst.join(".git/hooks").exists());
        assert_eq!(
            fs::read_to_string(dst.join("main.rs")).expect("read main"),
            "fn main() {}\n"
        );

        assert!(
            copy_dir_cow_with_hides(&src, &root.join("bad"), &["../escape".to_owned()]).is_err()
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn short_socket_dir_stays_well_under_macos_sun_len() {
        let long_id = SandboxId::new("tenant-production-very-long-sandbox-identifier-1234567890")
            .expect("valid id");
        let sock_dir = short_socket_dir(&long_id);
        let proxy_sock = format!(
            "{}_{GUEST_EGRESS_PROXY_PORT}",
            sock_dir.join("v.sock").display()
        );
        assert!(
            proxy_sock.len() < 80,
            "socket path {proxy_sock} must stay well below 104-byte macOS SUN_LEN"
        );
    }

    #[test]
    fn profile_catalog_trimming_resolves_kernel_boot_args_balloon_and_skips_initrd_for_custom_kernel()
     {
        let root = temp_dir("profile-trim");
        let default_kernel = root.join("vmlinux");
        let default_initrd = root.join("initramfs.img");
        let default_rootfs = root.join("rootfs.ext4");
        let custom_dir = root.join("trimmed");
        fs::create_dir_all(&custom_dir).expect("mkdir trimmed");
        let custom_kernel = custom_dir.join("vmlinux-micro");
        let custom_rootfs = custom_dir.join("python.ext4");
        for path in [
            &default_kernel,
            &default_initrd,
            &default_rootfs,
            &custom_kernel,
            &custom_rootfs,
        ] {
            fs::write(path, b"stub").expect("write stub artifact");
        }

        let overlay_json = serde_json::json!([{
            "name": "python-micro",
            "description": "Trimmed direct-boot profile",
            "kernel_ref": custom_kernel.display().to_string(),
            "rootfs_ref": custom_rootfs.display().to_string(),
            "boot_args": "console=hvc0 root=/dev/vda rw quiet init=/usr/local/bin/mabox-guest-agent",
            "default_vcpu_count": 1,
            "default_memory_mib": 512,
            "evict_on_pause": false,
            "balloon_mib": 128
        }])
        .to_string();

        let mut cfg =
            AppleVzRuntimeConfig::new(root.join("work"), &default_kernel, &default_rootfs);
        cfg.profiles = ProfileCatalog::from_json_overlay(&overlay_json).expect("valid overlay");
        cfg.evict_on_pause = true;
        let runtime = AppleVzRuntime::new(cfg);

        let spec = SandboxSpec {
            image_ref: "python:3.12".to_owned(),
            vcpu_count: 1,
            memory_mib: 512,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let policy = SandboxPolicy {
            profile: Some("python-micro".to_owned()),
            ..SandboxPolicy::default()
        };
        let settings = runtime.resolve_vz_settings(&policy, &spec);
        assert_eq!(settings.kernel_image, custom_kernel);
        assert_eq!(settings.initrd_image, None);
        assert_eq!(
            settings.rootfs_override.as_deref(),
            Some(custom_rootfs.as_path())
        );
        assert_eq!(
            settings.boot_args,
            "console=hvc0 root=/dev/vda rw quiet init=/usr/local/bin/mabox-guest-agent"
        );
        assert!(!settings.evict_on_pause);
        assert_eq!(settings.initial_balloon_target_mib, Some(384));
        assert_eq!(
            runtime
                .resolve_base_rootfs(&spec, &settings)
                .expect("rootfs"),
            custom_rootfs
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cross_architecture_checkpoint_and_golden_fail_closed() {
        let root = temp_dir("arch-guard");
        let kernel = root.join("vmlinux");
        let rootfs = root.join("rootfs.ext4");
        fs::write(&kernel, b"k").expect("write kernel");
        fs::write(&rootfs, b"r").expect("write rootfs");
        let mut runtime = AppleVzRuntime::new(AppleVzRuntimeConfig::new(
            root.join("work"),
            &kernel,
            &rootfs,
        ));

        let foreign_arch = if env::consts::ARCH == "aarch64" {
            "x86_64"
        } else {
            "aarch64"
        };

        // 1. Cross-architecture checkpoint restore fails closed.
        let cp_dir = runtime.checkpoint_dir("src-sb", "cp-foreign");
        fs::create_dir_all(&cp_dir).expect("mkdir cp");
        fs::write(cp_dir.join("rootfs.ext4"), b"r").expect("write cp rootfs");
        let meta = VzCheckpointMetadata {
            spec: PersistedVzSpec {
                image_ref: rootfs.display().to_string(),
                vcpu_count: 1,
                memory_mib: 256,
            },
            policy: SandboxPolicy::default(),
            guest_os: VzGuestOs::Linux,
            has_vmstate: true,
            has_data_disk: false,
            volume_disks: Vec::new(),
            has_placeholder_vdb: false,
            has_auxiliary_storage: false,
            hardware_model_path: None,
            host_shares: Vec::new(),
            arch: foreign_arch.to_owned(),
            kernel_fingerprint: "deadbeef".to_owned(),
            snapshot_kind: mabox_core::CheckpointKind::FullMemoryAndDisk,
            metadata: std::collections::BTreeMap::new(),
        };
        fs::write(
            cp_dir.join("checkpoint.json"),
            serde_json::to_vec(&meta).expect("encode meta"),
        )
        .expect("write meta");

        let target_id = SandboxId::new("restored-sb").expect("valid id");
        let err = runtime
            .restore_from(&target_id, "src-sb", &CheckpointRef::new("cp-foreign"))
            .expect_err("foreign architecture checkpoint must fail closed");
        assert!(matches!(err, AppleVzRuntimeError::Unsupported(_)));
        assert!(err.to_string().contains(foreign_arch));

        // 2. Golden template with foreign arch in ready.json is rejected.
        let golden = root.join("foreign-golden");
        fs::create_dir_all(&golden).expect("mkdir golden");
        fs::write(golden.join("vmstate.vz"), b"state").expect("state");
        fs::write(golden.join("rootfs.ext4"), b"rootfs").expect("rootfs");
        fs::write(golden.join("machine-id.bin"), b"id").expect("id");
        fs::write(
            golden.join("ready.json"),
            format!(r#"{{"arch":"{foreign_arch}","vcpu_count":1,"memory_mib":256}}"#),
        )
        .expect("ready");
        assert!(!AppleVzRuntime::golden_is_ready(&golden));

        fs::write(
            golden.join("ready.json"),
            format!(
                r#"{{"arch":"{}","vcpu_count":1,"memory_mib":256}}"#,
                env::consts::ARCH
            ),
        )
        .expect("matching ready");
        assert!(AppleVzRuntime::golden_is_ready(&golden));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn guest_mount_script_uses_zero_copy_overlayfs_with_fallback_and_optional_rosetta() {
        let policy = SandboxPolicy::default();
        let script = build_guest_mount_script(
            &policy,
            &[
                (0, "/workspace".to_owned(), false),
                (1, "/readonly".to_owned(), true),
            ],
            false,
            &[],
            true,
        )
        .expect("script should be generated");
        assert!(script.contains("mount -t virtiofs -o ro mabox_stage /mnt/mabox_stage"));
        assert!(script.contains("mount -t overlay overlay -o lowerdir=/mnt/mabox_stage/shadow_0,upperdir=/var/mabox/ovl/0/upper,workdir=/var/mabox/ovl/0/work,redirect_dir=on '/workspace'"));
        assert!(script.contains("mount -t overlay overlay -o lowerdir=/mnt/mabox_stage/shadow_0,upperdir=/var/mabox/ovl/0/upper,workdir=/var/mabox/ovl/0/work '/workspace'"));
        assert!(script.contains("mount -o remount,ro '/readonly'"));
        assert!(script.contains("cp -a /mnt/mabox_stage/shadow_0/. '/workspace'/"));
        assert!(script.contains("mount -t virtiofs -o ro rosetta /mnt/rosetta"));

        let block_script = build_guest_mount_script(
            &policy,
            &[],
            false,
            &[VzBlockMount {
                block_idx: 0,
                mount_path: "/repo".to_owned(),
                read_only: false,
                is_persistent_volume: false,
            }],
            false,
        )
        .expect("block script should be generated");
        assert!(block_script.contains("blockdev --flushbufs /dev/vdb"));
        assert!(block_script.contains("mount -t ext4 -o noatime,nodiratime /dev/vdb '/repo'"));

        let raw_block_script = build_guest_mount_script(
            &policy,
            &[],
            false,
            &[VzBlockMount {
                block_idx: 0,
                mount_path: "/dev/vdb".to_owned(),
                read_only: false,
                is_persistent_volume: false,
            }],
            false,
        )
        .expect("raw block script should be generated");
        assert!(raw_block_script.contains("blockdev --flushbufs /dev/vdb"));
        assert!(!raw_block_script.contains("mount -t ext4"));

        let vol_script = build_guest_mount_script(
            &policy,
            &[],
            false,
            &[VzBlockMount {
                block_idx: 0,
                mount_path: "/var/lib/postgresql/data".to_owned(),
                read_only: false,
                is_persistent_volume: true,
            }],
            false,
        )
        .expect("volume script should be generated");
        assert!(vol_script.contains("mkfs.ext4 -F -q -L mabox-vol /dev/vdb"));
        assert!(
            vol_script.contains(
                "mount -t ext4 -o noatime,nodiratime /dev/vdb '/var/lib/postgresql/data'"
            )
        );
    }

    #[test]
    fn apple_vz_prepares_clones_and_removes_persistent_volumes() {
        let dir = env::temp_dir().join(format!(
            "mabox-vz-vol-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let volumes_root = dir.join("volumes");
        let sandbox_dir = dir.join("sb-pg");
        fs::create_dir_all(&sandbox_dir).expect("mkdir sb");

        let mut policy = SandboxPolicy::default();
        policy
            .labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        policy.mounts.push(mabox_control::MountSpec {
            name: "pgdata".to_owned(),
            source: "pgdata".to_owned(),
            mount_path: "/var/lib/postgresql/data".to_owned(),
            read_only: false,
            kind: MountKind::Volume,
            write_mode: MountWriteMode::ReadWrite,
            volume: Some(mabox_control::VolumeMountConfig {
                volume_id: "pgdata".to_owned(),
                driver: mabox_core::fsm::volume::VolumeDriverKind::BlockUblk,
                size_mib: 64,
                epoch: 1,
                durable_lsn: 0,
                shared_posix: None,
                forked_from: None,
            }),
            ..mabox_control::MountSpec::default()
        });

        let cfg =
            AppleVzRuntimeConfig::new(dir.clone(), dir.join("vmlinux"), dir.join("rootfs.img"));
        let rt = AppleVzRuntime::new(cfg);
        let prepared = rt
            .prepare_host_shares("sb-pg", &sandbox_dir, &policy)
            .expect("prepare volume mount");
        assert_eq!(prepared.extra_disks.len(), 1);
        assert!(prepared.extra_disks[0].sync_full);
        assert!(!prepared.extra_disks[0].read_only);
        assert_eq!(prepared.volume_disks.len(), 1);
        assert!(prepared.volume_disks[0].host_path.is_file());
        assert_eq!(
            fs::metadata(&prepared.volume_disks[0].host_path)
                .expect("stat vol")
                .len(),
            64 * 1024 * 1024
        );

        let cloned = crate::storage_mounts::clone_persistent_volume_image(
            &volumes_root,
            "acme",
            "pgdata",
            "pgdata-fork",
        )
        .expect("cow clone volume");
        assert!(cloned.is_file());
        assert_eq!(
            fs::metadata(&cloned).expect("stat clone").len(),
            64 * 1024 * 1024
        );

        assert!(
            crate::storage_mounts::remove_persistent_volume_image_at_root(
                &volumes_root,
                "acme",
                "pgdata"
            )
            .expect("remove original")
        );
        assert!(
            crate::storage_mounts::remove_persistent_volume_image_at_root(
                &volumes_root,
                "acme",
                "pgdata-fork"
            )
            .expect("remove clone")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn checkpoint_metadata_placeholder_vdb_defaults_false_for_legacy_and_roundtrips() {
        let legacy_json = serde_json::json!({
            "spec": {
                "image_ref": "/rootfs.ext4",
                "vcpu_count": 2,
                "memory_mib": 1024
            },
            "policy": SandboxPolicy::default(),
            "has_vmstate": true,
            "has_data_disk": false,
            "host_shares": [],
            "arch": env::consts::ARCH,
            "kernel_fingerprint": "abc"
        });
        let legacy: VzCheckpointMetadata =
            serde_json::from_value(legacy_json).expect("decode legacy checkpoint metadata");
        assert!(!legacy.has_placeholder_vdb);
        assert!(!legacy.has_data_disk);

        let mut modern = legacy;
        modern.has_placeholder_vdb = true;
        let encoded = serde_json::to_vec(&modern).expect("encode modern metadata");
        let decoded: VzCheckpointMetadata =
            serde_json::from_slice(&encoded).expect("decode modern metadata");
        assert!(decoded.has_placeholder_vdb);
        assert_eq!(decoded.spec.vcpu_count, 2);
        assert_eq!(decoded.spec.memory_mib, 1024);
    }

    #[test]
    #[cfg(unix)]
    #[allow(clippy::too_many_lines)]
    fn macos_slot_coordinator_enforces_apple_2_vm_cap_with_lru_eviction_and_exec_pinning() {
        use std::os::unix::net::UnixListener;

        fn spawn_mock_ctl(sock_path: &Path) -> Arc<Mutex<Vec<String>>> {
            let log = Arc::new(Mutex::new(Vec::new()));
            let log_clone = Arc::clone(&log);
            let listener = UnixListener::bind(sock_path).expect("bind mock ctl socket");
            thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let mut reader = BufReader::new(&stream);
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                        continue;
                    }
                    let cmd_json: serde_json::Value =
                        serde_json::from_str(line.trim()).expect("valid ctl json");
                    let cmd = cmd_json["cmd"].as_str().unwrap_or("").to_owned();
                    log_clone.lock().expect("lock log").push(cmd.clone());
                    if cmd == "save"
                        && let Some(path) = cmd_json["state_path"].as_str()
                    {
                        fs::write(path, b"mock-vmstate-v1").expect("write mock vmstate");
                    }
                    let mut writer = &stream;
                    let _ = writer.write_all(b"{\"ok\":true}\n");
                    if cmd == "stop" {
                        break;
                    }
                }
            });
            log
        }

        let stamp = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_micros());
        let root = PathBuf::from(format!("/tmp/mb2s-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&root).expect("create short sock root");
        // Strictly clamps to Apple's physical ceiling (<= 2) even if caller asks for 10.
        let coordinator = Arc::new(
            MacosVmSlotCoordinator::new(10).with_slot_wait_timeout(Duration::from_millis(120)),
        );
        assert_eq!(
            coordinator.max_active_slots(),
            APPLE_MAX_CONCURRENT_MACOS_VMS
        );

        let sb_a = SandboxId::new("mac-a").expect("id a");
        let sb_b = SandboxId::new("mac-b").expect("id b");
        let sb_c = SandboxId::new("mac-c").expect("id c");

        let ctl_a = root.join("a.ctl");
        let ctl_b = root.join("b.ctl");
        let ctl_c = root.join("c.ctl");
        let state_a = root.join("a-evict.vz");
        let state_b = root.join("b-evict.vz");
        let state_c = root.join("c-evict.vz");
        let evicted_a = Arc::new(AtomicBool::new(false));
        let evicted_b = Arc::new(AtomicBool::new(false));
        let evicted_c = Arc::new(AtomicBool::new(false));

        let log_a = spawn_mock_ctl(&ctl_a);
        let log_b = spawn_mock_ctl(&ctl_b);
        let _log_c = spawn_mock_ctl(&ctl_c);

        // 1. Acquire both physical slots for mac-a and mac-b.
        assert_eq!(coordinator.reserve_slot(&sb_a).expect("slot a"), None);
        coordinator.commit_slot(&sb_a, ctl_a, state_a.clone(), Arc::clone(&evicted_a), false);
        assert_eq!(coordinator.reserve_slot(&sb_b).expect("slot b"), None);
        coordinator.commit_slot(&sb_b, ctl_b, state_b.clone(), Arc::clone(&evicted_b), false);
        assert_eq!(coordinator.stats().active_slots, 2);

        // 2. Pin BOTH slots with active exec leases -> 3rd sandbox must NOT evict mid-exec.
        let lease_a = coordinator.acquire_exec_lease(&sb_a).expect("lease a");
        let lease_b = coordinator.acquire_exec_lease(&sb_b).expect("lease b");
        let busy_err = coordinator
            .reserve_slot(&sb_c)
            .expect_err("cannot evict while both slots are mid-exec");
        assert!(busy_err.to_string().contains("actively busy"));

        // 3. Drop lease_a (mac-a becomes idle while mac-b is still mid-exec) -> mac-c
        //    must deterministically evict idle mac-a via pause -> save -> stop!
        drop(lease_a);
        let evicted = coordinator
            .reserve_slot(&sb_c)
            .expect("slot c evicts idle mac-a");
        assert_eq!(evicted, Some(sb_a.clone()));
        assert!(evicted_a.load(Ordering::Acquire));
        assert!(
            state_a.is_file(),
            "victim hardware state must be saved to disk"
        );
        assert_eq!(
            *log_a.lock().expect("log a"),
            vec!["pause".to_owned(), "save".to_owned(), "stop".to_owned()]
        );
        assert!(log_b.lock().expect("log b").is_empty());
        coordinator.commit_slot(&sb_c, ctl_c, state_c, Arc::clone(&evicted_c), false);

        // 4. Release mac-b lease; mac-b is now LRU idle -> mac-a demand swap-in evicts mac-b!
        drop(lease_b);
        let evicted_second = coordinator
            .reserve_slot(&sb_a)
            .expect("mac-a swap-in evicts LRU mac-b");
        assert_eq!(evicted_second, Some(sb_b.clone()));
        assert!(evicted_b.load(Ordering::Acquire));
        assert!(state_b.is_file());
        let ctl_a2 = root.join("a2.ctl");
        let _log_a2 = spawn_mock_ctl(&ctl_a2);
        let evicted_a2 = Arc::new(AtomicBool::new(false));
        coordinator.commit_slot(&sb_a, ctl_a2, state_a, evicted_a2, true);

        let stats = coordinator.stats();
        assert_eq!(stats.active_slots, 2);
        assert_eq!(stats.evictions_total, 2);
        assert_eq!(stats.swap_ins_total, 1);
        assert_eq!(
            stats.active_sandboxes,
            vec!["mac-a".to_owned(), "mac-c".to_owned()]
        );

        coordinator.release_slot(&sb_a);
        coordinator.release_slot(&sb_c);
        assert_eq!(coordinator.stats().active_slots, 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn macos_image_bundle_discovery_and_guest_detection() {
        let root = temp_dir("macos-bundle");
        let bundle_dir = root.join("sonoma-xcode");
        fs::create_dir_all(&bundle_dir).expect("mkdir bundle");
        assert!(load_macos_image_bundle(&bundle_dir).is_none());

        fs::write(bundle_dir.join("disk.img"), b"apfs-disk").expect("disk");
        fs::write(bundle_dir.join("aux.img"), b"nvram").expect("aux");
        fs::write(bundle_dir.join("hardware-model.bin"), b"hw").expect("hw");
        fs::write(bundle_dir.join("vmstate.vz"), b"golden-state").expect("vmstate");

        let bundle = load_macos_image_bundle(&bundle_dir).expect("valid macos bundle");
        assert_eq!(bundle.disk_image, bundle_dir.join("disk.img"));
        assert!(bundle.golden_vmstate.is_some());

        let make_spec = |image: &str, vcpu: u8, mem: u32| SandboxSpec {
            image_ref: image.to_owned(),
            vcpu_count: vcpu,
            memory_mib: mem,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let mac_spec = make_spec("macos://sonoma-xcode", 4, 4096);
        assert!(AppleVzRuntime::is_macos_guest_request(
            &mac_spec,
            &SandboxPolicy::default()
        ));
        let dir_spec = make_spec(&bundle_dir.display().to_string(), 4, 4096);
        assert!(AppleVzRuntime::is_macos_guest_request(
            &dir_spec,
            &SandboxPolicy::default()
        ));
        let linux_spec = make_spec("/rootfs.ext4", 2, 512);
        assert!(!AppleVzRuntime::is_macos_guest_request(
            &linux_spec,
            &SandboxPolicy::default()
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[cfg(unix)]
    fn macos_slot_coordinator_resumes_victim_when_save_or_stop_fails() {
        use std::os::unix::net::UnixListener;

        fn spawn_failing_ctl(sock_path: &Path, fail_cmd: &'static str) -> Arc<Mutex<Vec<String>>> {
            let log = Arc::new(Mutex::new(Vec::new()));
            let log_clone = Arc::clone(&log);
            let listener = UnixListener::bind(sock_path).expect("bind mock ctl socket");
            thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let mut reader = BufReader::new(&stream);
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                        continue;
                    }
                    let cmd_json: serde_json::Value =
                        serde_json::from_str(line.trim()).expect("valid ctl json");
                    let cmd = cmd_json["cmd"].as_str().unwrap_or("").to_owned();
                    log_clone.lock().expect("lock log").push(cmd.clone());
                    let mut writer = &stream;
                    if cmd == fail_cmd {
                        let _ =
                            writer.write_all(b"{\"ok\":false,\"error\":\"injected failure\"}\n");
                    } else {
                        let _ = writer.write_all(b"{\"ok\":true}\n");
                    }
                    if cmd == "resume" {
                        break;
                    }
                }
            });
            log
        }

        let stamp = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_micros());
        let root = PathBuf::from(format!("/tmp/mb2f-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&root).expect("create short sock root");

        // Case 1: save fails after pause -> coordinator MUST send resume & keep victim active!
        let coord1 =
            MacosVmSlotCoordinator::new(1).with_slot_wait_timeout(Duration::from_millis(80));
        let sb_a = SandboxId::new("mac-fail-a").expect("id a");
        let sb_b = SandboxId::new("mac-fail-b").expect("id b");
        let ctl_a = root.join("fa.ctl");
        let log_a = spawn_failing_ctl(&ctl_a, "save");
        let evicted_a = Arc::new(AtomicBool::new(false));
        assert_eq!(coord1.reserve_slot(&sb_a).expect("slot a"), None);
        coord1.commit_slot(
            &sb_a,
            ctl_a,
            root.join("fa.vz"),
            Arc::clone(&evicted_a),
            false,
        );

        assert!(coord1.reserve_slot(&sb_b).is_err());
        assert!(!evicted_a.load(Ordering::Acquire));
        assert_eq!(coord1.stats().active_slots, 1);
        assert_eq!(
            *log_a.lock().expect("log a"),
            vec!["pause".to_owned(), "save".to_owned(), "resume".to_owned()]
        );

        // Case 2: stop fails after save -> coordinator MUST send resume & keep victim active!
        let coord2 =
            MacosVmSlotCoordinator::new(1).with_slot_wait_timeout(Duration::from_millis(80));
        let ctl_c = root.join("fc.ctl");
        let log_c = spawn_failing_ctl(&ctl_c, "stop");
        let evicted_c = Arc::new(AtomicBool::new(false));
        assert_eq!(coord2.reserve_slot(&sb_a).expect("slot a2"), None);
        coord2.commit_slot(
            &sb_a,
            ctl_c,
            root.join("fc.vz"),
            Arc::clone(&evicted_c),
            false,
        );

        assert!(coord2.reserve_slot(&sb_b).is_err());
        assert!(!evicted_c.load(Ordering::Acquire));
        assert_eq!(coord2.stats().active_slots, 1);
        assert_eq!(
            *log_c.lock().expect("log c"),
            vec![
                "pause".to_owned(),
                "save".to_owned(),
                "stop".to_owned(),
                "resume".to_owned()
            ]
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn macos_slot_coordinator_transfers_evicted_slot_atomically_under_waiter_contention() {
        use std::io::{BufRead, BufReader, Write as _};
        use std::os::unix::net::UnixListener;

        let uniq = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
            % 1_000_000;
        let sock_dir =
            PathBuf::from("/tmp").join(format!("mbx-vz-race-{}-{uniq}", std::process::id()));
        fs::create_dir_all(&sock_dir).expect("mkdir sock_dir");
        let ctl_sock = sock_dir.join("victim.ctl");
        let listener = UnixListener::bind(&ctl_sock).expect("bind mock ctl UDS");

        // Slow UDS `save` reply forces `evictor` to perform eviction I/O while `waiter`
        // actively contends on the coordinator condvar (non-vacuous Bug #1 repro).
        let ctl_thread = thread::spawn(move || {
            for incoming in listener.incoming().take(3) {
                let Ok(mut stream) = incoming else { break };
                let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
                if line.contains("\"save\"") {
                    thread::sleep(Duration::from_millis(40));
                }
                let _ = stream.write_all(b"{\"ok\":true}\n");
                let _ = stream.flush();
                if line.contains("\"stop\"") {
                    break;
                }
            }
        });

        let coord = Arc::new(
            MacosVmSlotCoordinator::new(1).with_slot_wait_timeout(Duration::from_millis(250)),
        );
        let sb_victim = SandboxId::new("mac-race-victim").expect("victim");
        let sb_evictor = SandboxId::new("mac-race-evictor").expect("evictor");
        let sb_waiter = SandboxId::new("mac-race-waiter").expect("waiter");

        assert_eq!(coord.reserve_slot(&sb_victim).expect("slot victim"), None);
        coord.commit_slot(
            &sb_victim,
            ctl_sock,
            sock_dir.join("victim.vz"),
            Arc::new(AtomicBool::new(false)),
            false,
        );

        let c_evictor = Arc::clone(&coord);
        let ev_id = sb_evictor.clone();
        let evictor_handle = thread::spawn(move || c_evictor.reserve_slot(&ev_id));

        // Launch contending waiter while `evictor` is mid-eviction over UDS.
        thread::sleep(Duration::from_millis(10));
        let c_waiter = Arc::clone(&coord);
        let w_id = sb_waiter.clone();
        let waiter_handle = thread::spawn(move || c_waiter.reserve_slot(&w_id));

        let evicted = evictor_handle
            .join()
            .expect("join evictor")
            .expect("evictor must atomically claim freed slot");
        let waiter_res = waiter_handle.join().expect("join waiter");
        let _ = ctl_thread.join();
        let _ = fs::remove_dir_all(&sock_dir);

        assert_eq!(evicted, Some(sb_victim));
        assert!(
            waiter_res.is_err(),
            "contending waiter must NOT steal evictor's freed slot"
        );
        let stats = coord.stats();
        assert_eq!(stats.active_slots, 1);
        assert_eq!(stats.evictions_total, 1);
        assert_eq!(stats.active_sandboxes, vec![sb_evictor.as_str().to_owned()]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn vz_helper_swift_compiles_cleanly_and_parent_death_watchdogs_terminate_promptly() {
        use nix::sys::signal::{Signal, kill};
        use nix::unistd::Pid;

        struct CleanupGuard {
            dir: PathBuf,
            pids: Vec<i32>,
        }

        impl Drop for CleanupGuard {
            fn drop(&mut self) {
                for &pid in &self.pids {
                    if pid > 1 {
                        let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
                    }
                }
                let _ = fs::remove_dir_all(&self.dir);
            }
        }

        if !Path::new("/usr/bin/swiftc").is_file() {
            return;
        }

        let uniq = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = env::temp_dir().join(format!(
            "mabox-vz-watchdog-test-{}-{uniq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        let mut guard = CleanupGuard {
            dir: dir.clone(),
            pids: Vec::new(),
        };

        // 1. Verify embedded vz_helper.swift compiles cleanly with zero warnings/errors
        //    and --probe works normally.
        let real_swift = dir.join("vz_helper.swift");
        let real_bin = dir.join("mabox-vz-helper");
        fs::write(&real_swift, VZ_HELPER_SWIFT_SOURCE).expect("write vz_helper.swift");
        let compile = Command::new("swiftc")
            .args(["-O", "-framework", "Virtualization"])
            .arg(&real_swift)
            .arg("-o")
            .arg(&real_bin)
            .stdin(Stdio::null())
            .output()
            .expect("invoke swiftc");
        assert!(
            compile.status.success(),
            "swiftc failed: {}",
            String::from_utf8_lossy(&compile.stderr)
        );
        assert!(
            compile.stderr.is_empty(),
            "vz_helper.swift produced compiler warnings: {}",
            String::from_utf8_lossy(&compile.stderr)
        );

        let probe = Command::new(&real_bin)
            .arg("--probe")
            .stdin(Stdio::null())
            .output()
            .expect("run --probe");
        assert!(probe.status.success(), "--probe must succeed");
        let probe_json: serde_json::Value =
            serde_json::from_slice(&probe.stdout).expect("parse --probe JSON");
        assert!(probe_json.get("supported").is_some());

        // 2. Compile a watchdog test harness reusing the exact installParentDeathWatchdogs()
        //    implementation from vz_helper.swift by replacing only the trailing `main()` call.
        let stripped = VZ_HELPER_SWIFT_SOURCE
            .trim_end()
            .strip_suffix("main()")
            .expect("vz_helper.swift ends with main()");
        let harness_source = format!(
            r#"{stripped}
func testWatchdogMain() {{
    let args = CommandLine.arguments
    if args.count == 6 && args[1] == "--spawn-parent" {{
        let mode = args[2]
        let pidFile = args[3]
        let readyFile = args[4]
        let reasonFile = args[5]
        let child = Process()
        child.executableURL = URL(fileURLWithPath: args[0])
        child.arguments = ["--watch", readyFile, reasonFile]
        var pipeHolder: Pipe? = nil
        if mode == "pipe" {{
            let pipe = Pipe()
            child.standardInput = pipe
            pipeHolder = pipe
        }} else {{
            child.standardInput = FileHandle.nullDevice
        }}
        do {{
            try child.run()
            try "\(child.processIdentifier)\n".write(
                toFile: pidFile,
                atomically: true,
                encoding: .utf8
            )
        }} catch {{
            fputs("spawn failed: \(error)\n", stderr)
            exit(1)
        }}
        withExtendedLifetime(pipeHolder) {{
            while true {{
                sleep(60)
            }}
        }}
    }}
    guard args.count == 4 && args[1] == "--watch" else {{
        exit(2)
    }}
    let readyFile = args[2]
    let reasonFile = args[3]
    let initialParentPid = getppid()
    let q = DispatchQueue(label: "mabox.vz.watchdog.test")
    var triggered = false
    let handles = installParentDeathWatchdogs(initialParentPid: initialParentPid, queue: q) {{ reason in
        if triggered {{ return }}
        triggered = true
        try? "WATCHDOG \(reason)\n".write(toFile: reasonFile, atomically: true, encoding: .utf8)
        exit(0)
    }}
    try? "READY\n".write(toFile: readyFile, atomically: true, encoding: .utf8)
    withExtendedLifetime(handles) {{
        dispatchMain()
    }}
}}

testWatchdogMain()
"#
        );
        let harness_swift = dir.join("watchdog_harness.swift");
        let harness_bin = dir.join("watchdog_harness");
        fs::write(&harness_swift, harness_source).expect("write watchdog harness");
        let harness_compile = Command::new("swiftc")
            .args(["-O", "-framework", "Virtualization"])
            .arg(&harness_swift)
            .arg("-o")
            .arg(&harness_bin)
            .stdin(Stdio::null())
            .output()
            .expect("compile watchdog harness");
        assert!(
            harness_compile.status.success(),
            "harness swiftc failed: {}",
            String::from_utf8_lossy(&harness_compile.stderr)
        );

        let run_sigkill_case = |mode: &str, guard: &mut CleanupGuard| -> String {
            let pid_file = dir.join(format!("{mode}.pid"));
            let ready_file = dir.join(format!("{mode}.ready"));
            let reason_file = dir.join(format!("{mode}.reason"));

            let mut parent = Command::new(&harness_bin)
                .args(["--spawn-parent", mode])
                .arg(&pid_file)
                .arg(&ready_file)
                .arg(&reason_file)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn parent launcher");
            let parent_pid = i32::try_from(parent.id()).expect("parent pid fits i32");
            guard.pids.push(parent_pid);

            let wait_deadline = Instant::now() + Duration::from_secs(5);
            while !ready_file.is_file() || !pid_file.is_file() {
                assert!(
                    Instant::now() < wait_deadline,
                    "timed out waiting for {mode} watchdog to become ready"
                );
                thread::sleep(Duration::from_millis(10));
            }
            let child_pid: i32 = fs::read_to_string(&pid_file)
                .expect("read child pid")
                .trim()
                .parse()
                .expect("parse child pid");
            guard.pids.push(child_pid);

            // Confirm the watchdog stays alive while the parent is alive.
            thread::sleep(Duration::from_millis(100));
            assert!(
                kill(Pid::from_raw(child_pid), None).is_ok(),
                "{mode} watchdog exited prematurely while parent was still alive"
            );

            // Abruptly SIGKILL the parent process (cannot run Drop or signal handlers).
            parent.kill().expect("SIGKILL parent");
            let _ = parent.wait();

            // Verify the orphaned child terminates promptly via the watchdog.
            let exit_deadline = Instant::now() + Duration::from_secs(3);
            let mut exited = false;
            while Instant::now() < exit_deadline {
                if kill(Pid::from_raw(child_pid), None).is_err() {
                    exited = true;
                    break;
                }
                thread::sleep(Duration::from_millis(15));
            }
            assert!(
                exited,
                "{mode} watchdog (pid={child_pid}) lingered as an orphan after parent SIGKILL"
            );
            fs::read_to_string(&reason_file).unwrap_or_default()
        };

        let pipe_reason = run_sigkill_case("pipe", &mut guard);
        assert!(
            pipe_reason.starts_with("WATCHDOG "),
            "expected watchdog trigger on pipe parent SIGKILL, got {pipe_reason:?}"
        );

        let devnull_reason = run_sigkill_case("devnull", &mut guard);
        assert!(
            devnull_reason.starts_with("WATCHDOG parent-pid-"),
            "expected parent-pid exit watchdog trigger on devnull parent SIGKILL, got {devnull_reason:?}"
        );

        // 3. Direct pipe-EOF test while parent process stays alive (proves stdin-eof
        //    independently of parent process exit and immune to PID reuse).
        let eof_ready = dir.join("direct-eof.ready");
        let eof_reason = dir.join("direct-eof.reason");
        let mut eof_child = Command::new(&harness_bin)
            .args(["--watch"])
            .arg(&eof_ready)
            .arg(&eof_reason)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn direct-eof watchdog");
        let eof_pid = i32::try_from(eof_child.id()).expect("eof pid fits i32");
        guard.pids.push(eof_pid);
        let eof_stdin = eof_child.stdin.take().expect("piped stdin");

        let ready_deadline = Instant::now() + Duration::from_secs(5);
        while !eof_ready.is_file() {
            assert!(
                Instant::now() < ready_deadline,
                "timed out waiting for direct-eof watchdog"
            );
            thread::sleep(Duration::from_millis(10));
        }
        thread::sleep(Duration::from_millis(100));
        assert!(
            eof_child.try_wait().expect("try_wait").is_none(),
            "direct-eof watchdog exited prematurely while stdin pipe was still open"
        );

        drop(eof_stdin);
        let eof_deadline = Instant::now() + Duration::from_secs(3);
        let mut eof_status = None;
        while Instant::now() < eof_deadline {
            if let Some(status) = eof_child.try_wait().expect("try_wait after eof") {
                eof_status = Some(status);
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert!(
            eof_status.is_some_and(|s| s.success()),
            "direct-eof watchdog did not exit cleanly on stdin EOF: {eof_status:?}"
        );
        let eof_reason_text = fs::read_to_string(&eof_reason).unwrap_or_default();
        assert_eq!(
            eof_reason_text.trim(),
            "WATCHDOG stdin-eof",
            "expected explicit stdin-eof trigger, got {eof_reason_text:?}"
        );
    }

    #[test]
    fn apple_vz_policy_uses_builtin_proxy_truth_table_and_symlink_copy() {
        // 1. Default policy (allow_egress, no hosts/secrets/upstream): false.
        let default_policy = SandboxPolicy::default();
        assert!(!AppleVzRuntime::policy_uses_builtin_proxy(&default_policy));

        // 2. allow_private_ips alone MUST NOT force builtin proxy (#286).
        let mut priv_only = SandboxPolicy::default();
        priv_only.network.allow_private_ips = true;
        assert!(!AppleVzRuntime::policy_uses_builtin_proxy(&priv_only));

        // 3. default_egress = Deny alone (egress_proxy::policy_uses_builtin_proxy == false) -> true.
        let mut deny_only = SandboxPolicy::default();
        deny_only.network.default_egress = NetworkAction::Deny;
        assert!(AppleVzRuntime::policy_uses_builtin_proxy(&deny_only));

        // 4. allowed_hosts alone (default_egress == Allow) -> true.
        let mut allow_host = SandboxPolicy::default();
        allow_host.network.allowed_hosts = vec!["api.github.com".to_owned()];
        assert!(AppleVzRuntime::policy_uses_builtin_proxy(&allow_host));

        // 5. copy_dir_recursive preserves visible symlinks while blocking hidden symlink targets.
        #[cfg(unix)]
        {
            let dir =
                std::env::temp_dir().join(format!("mabox-vz-symlink-copy-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let src = dir.join("src");
            let dst = dir.join("dst");
            fs::create_dir_all(&src).expect("mkdir src");
            fs::write(src.join("visible.txt"), b"ok").expect("write visible");
            fs::write(src.join(".env"), b"SECRET=1").expect("write .env");
            std::os::unix::fs::symlink("visible.txt", src.join("link_ok.txt")).expect("symlink ok");
            std::os::unix::fs::symlink(".env", src.join("link_secret.txt"))
                .expect("symlink secret");

            let hides = vec![PathBuf::from(".env")];
            super::copy_dir_recursive(&src, &dst, Path::new(""), &hides).expect("copy");
            assert!(dst.join("visible.txt").is_file());
            assert!(!dst.join(".env").exists());
            assert!(dst.join("link_ok.txt").symlink_metadata().is_ok());
            assert!(dst.join("link_secret.txt").symlink_metadata().is_err());

            // Second copy over existing symlink destination must overwrite cleanly.
            super::copy_dir_recursive(&src, &dst, Path::new(""), &hides).expect("copy 2");
            assert!(dst.join("link_ok.txt").symlink_metadata().is_ok());

            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_lines)]
    #[test]
    fn apple_vz_deflate_balloon_under_relief_issue_145() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::net::UnixListener;
        use std::sync::Mutex as StdMutex;

        let dir = std::env::temp_dir().join(format!("mabox-vz-deflate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let sock_path = dir.join("ctl.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind unix");
        let received = Arc::new(StdMutex::new(Vec::<String>::new()));
        let recv_srv = Arc::clone(&received);
        let srv = thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut line = String::new();
                let mut reader = BufReader::new(&stream);
                let _ = reader.read_line(&mut line);
                recv_srv.lock().expect("lock").push(line.trim().to_owned());
                let _ = stream.write_all(b"{\"ok\":true}\n");
                let _ = stream.flush();
            }
        });

        let mut cfg = AppleVzRuntimeConfig::new(&dir, dir.join("vmlinux"), dir.join("rootfs.img"));
        cfg.balloon_step_mib = 64;
        let mut rt = AppleVzRuntime::new(cfg);

        let make_sb = |name: &str,
                       mem_mib: u32,
                       target_mib: u64,
                       lifecycle: mabox_core::fsm::node::RuntimeInstancePhase,
                       evicted: bool| {
            let child = Command::new("/bin/sleep").arg("30").spawn().expect("sleep");
            (
                SandboxId::new(name).expect("id"),
                super::ManagedVzSandbox {
                    child,
                    parent_stdin: None,
                    guest_os: VzGuestOs::Linux,
                    sandbox_dir: dir.join(name),
                    sock_dir: dir.join(name),
                    ctl_socket: sock_path.clone(),
                    guest_agent: GuestAgentClient::new(dir.join("vsock"), super::GUEST_AGENT_PORT),
                    rootfs_path: dir.join("rootfs.img"),
                    data_disk_path: None,
                    volume_disks: Vec::new(),
                    has_placeholder_vdb: false,
                    machine_id_path: dir.join("mid"),
                    hardware_model_path: None,
                    auxiliary_storage_path: None,
                    eviction_vmstate_path: None,
                    slot_evicted: Arc::new(AtomicBool::new(evicted)),
                    spec: SandboxSpec {
                        image_ref: "oci://example/alpine:latest".to_owned(),
                        vcpu_count: 1,
                        memory_mib: mem_mib,
                        hard_ttl: None,
                        lease_ttl: None,
                        renewal_window: Duration::from_secs(30),
                    },
                    policy: SandboxPolicy::default(),
                    host_shares: Vec::new(),
                    proxy_handle: None,
                    proxy_env: BTreeMap::new(),
                    balloon_target_mib: target_mib,
                    lifecycle,
                    _shared_posix_lease: None,
                },
            )
        };

        // 1. Active inflated by 128 MiB -> needs 2 steps of 64 MiB (1st step still inflated).
        let (id1, sb1) = make_sb(
            "vz-inflated-2",
            512,
            384,
            mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
            false,
        );
        // 2. Active inflated by 64 MiB -> reaches ceiling in 1 step.
        let (id2, sb2) = make_sb(
            "vz-inflated-1",
            512,
            448,
            mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
            false,
        );
        // 3. Paused VM -> skipped.
        let (id3, sb3) = make_sb(
            "vz-paused",
            512,
            256,
            mabox_core::fsm::node::RuntimeInstancePhase::PausedFenced,
            false,
        );
        // 4. Evicted VM -> skipped.
        let (id4, sb4) = make_sb(
            "vz-evicted",
            512,
            256,
            mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
            true,
        );
        // 5. Already at ceiling -> skipped.
        let (id5, sb5) = make_sb(
            "vz-at-ceiling",
            512,
            512,
            mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
            false,
        );
        rt.sandboxes.insert(id1.clone(), sb1);
        rt.sandboxes.insert(id2.clone(), sb2);
        rt.sandboxes.insert(id3, sb3);
        rt.sandboxes.insert(id4, sb4);
        rt.sandboxes.insert(id5, sb5);

        let (deflated1, rem1) = rt.deflate_balloon_under_relief();
        assert_eq!((deflated1, rem1), (2, 1));
        assert_eq!(rt.sandboxes[&id1].balloon_target_mib, 448);
        assert_eq!(rt.sandboxes[&id2].balloon_target_mib, 512);

        let (deflated2, rem2) = rt.deflate_balloon_under_relief();
        assert_eq!((deflated2, rem2), (1, 0));
        assert_eq!(rt.sandboxes[&id1].balloon_target_mib, 512);

        let _ = srv.join();
        let cmds = received.lock().expect("lock");
        assert_eq!(cmds.len(), 3);
        assert!(
            cmds.iter()
                .any(|c| c.contains(&format!("{}", 448_u64 * 1024 * 1024))),
            "expected 448 MiB target_bytes command, got {cmds:?}"
        );
        assert!(
            cmds.iter()
                .any(|c| c.contains(&format!("{}", 512_u64 * 1024 * 1024))),
            "expected 512 MiB target_bytes command, got {cmds:?}"
        );

        for sb in rt.sandboxes.values_mut() {
            let _ = sb.child.kill();
            let _ = sb.child.wait();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn apple_vz_shared_posix_shares_guest_script_fork_and_remove_volume() {
        let dir = std::env::temp_dir().join(format!("mabox-vz-sp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let cfg =
            AppleVzRuntimeConfig::new(dir.join("state"), dir.join("kernel"), dir.join("initrd"));
        let mut rt = AppleVzRuntime::new(cfg);
        let mgr = Arc::new(
            crate::shared_posix::SharedPosixVolumeManager::new(dir.join("shared-posix"), "vz-test")
                .with_kernel_mounts_enabled(false),
        );
        rt.shared_posix_volumes = Arc::clone(&mgr);
        assert!(!rt.remove_volume("acme", "ws-vz-missing").expect("missing"));

        let mut pol = SandboxPolicy::default();
        pol.labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        pol.mounts.push(mabox_control::MountSpec {
            name: "rw".to_owned(),
            kind: MountKind::Volume,
            mount_path: "/ws-rw".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::ReadWrite,
            volume: Some(mabox_control::VolumeMountConfig {
                volume_id: "ws-vz-1".to_owned(),
                driver: mabox_control::VolumeDriverKind::SharedPosix,
                size_mib: 64,
                epoch: 1,
                durable_lsn: 0,
                shared_posix: Some(mabox_control::SharedPosixVolumeConfig::default()),
                forked_from: None,
            }),
            ..mabox_control::MountSpec::default()
        });
        pol.mounts.push(mabox_control::MountSpec {
            name: "ro-mode".to_owned(),
            kind: MountKind::Volume,
            mount_path: "/ws-ro".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::ReadOnly,
            volume: Some(mabox_control::VolumeMountConfig {
                volume_id: "ws-vz-2".to_owned(),
                driver: mabox_control::VolumeDriverKind::SharedPosix,
                size_mib: 64,
                epoch: 1,
                durable_lsn: 0,
                shared_posix: Some(mabox_control::SharedPosixVolumeConfig::default()),
                forked_from: None,
            }),
            ..mabox_control::MountSpec::default()
        });
        pol.mounts.push(mabox_control::MountSpec {
            name: "ro-flag".to_owned(),
            kind: MountKind::Volume,
            mount_path: "/ws-ro-flag".to_owned(),
            read_only: true,
            write_mode: MountWriteMode::ReadWrite,
            volume: Some(mabox_control::VolumeMountConfig {
                volume_id: "ws-vz-3".to_owned(),
                driver: mabox_control::VolumeDriverKind::SharedPosix,
                size_mib: 64,
                epoch: 1,
                durable_lsn: 0,
                shared_posix: Some(mabox_control::SharedPosixVolumeConfig::default()),
                forked_from: None,
            }),
            ..mabox_control::MountSpec::default()
        });

        let sb_dir = dir.join("sb-vz-sp");
        fs::create_dir_all(&sb_dir).expect("mkdir sb");
        let prepared = rt
            .prepare_host_shares("sb-vz-sp", &sb_dir, &pol)
            .expect("prepare shares");
        assert_eq!(prepared.shares.len(), 4); // stage share + 3 SharedPosix shares
        assert!(
            !prepared.shares[1].read_only,
            "RW SharedPosix share must be writable"
        );
        assert!(
            prepared.shares[2].read_only,
            "MountWriteMode::ReadOnly SharedPosix share must be read-only"
        );
        assert!(
            prepared.shares[3].read_only,
            "read_only=true SharedPosix share must be read-only"
        );
        let script = build_guest_mount_script(&pol, &prepared.shadow_copies, false, &[], false)
            .expect("mount script");
        assert!(script.contains("mount -t virtiofs  mabox_m0 '/ws-rw'"));
        assert!(script.contains("mount -t virtiofs -o ro mabox_m1 '/ws-ro'"));
        assert!(script.contains("mount -t virtiofs -o ro mabox_m2 '/ws-ro-flag'"));

        // Live fork while mounted succeeds; remove while mounted fails closed.
        let report = rt
            .fork_volume("acme", "ws-vz-1", "ws-vz-branch", 64)
            .expect("fork");
        assert_eq!(report.target_volume_id, "ws-vz-branch");
        assert!(rt.remove_volume("acme", "ws-vz-1").is_err());

        // Dropping `prepared` triggers RAII `SharedPosixSandboxLease::drop` automatically!
        drop(prepared);
        assert_eq!(mgr.attached_sandbox_count("acme", "ws-vz-1"), 0);
        assert!(rt.remove_volume("acme", "ws-vz-1").expect("remove 1"));
        assert!(rt.remove_volume("acme", "ws-vz-2").expect("remove 2"));
        assert!(rt.remove_volume("acme", "ws-vz-3").expect("remove 3"));
        assert!(
            rt.remove_volume("acme", "ws-vz-branch")
                .expect("remove branch")
        );
        assert!(
            !rt.remove_volume("acme", "ws-vz-1")
                .expect("already removed")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn apple_vz_volume_helpers_and_error_guards_are_strict() {
        let dir = env::temp_dir().join(format!(
            "mabox-vz-helpers-p1-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let cfg = AppleVzRuntimeConfig::new(
            dir.join("work"),
            dir.join("missing-vmlinux"),
            dir.join("missing-rootfs.img"),
        );
        let mut rt = AppleVzRuntime::new(cfg);
        assert_eq!(rt.volumes_root(), dir.join("work").join("volumes"));

        // prepare_volume_mount rejects unsupported driver & missing metadata, sets sync_full=!read_only.
        let mut ro_vol = mabox_control::MountSpec {
            name: "ro".to_owned(),
            kind: MountKind::Volume,
            mount_path: "/ro".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::ReadOnly,
            volume: Some(mabox_control::VolumeMountConfig {
                volume_id: "vol-ro".to_owned(),
                driver: mabox_core::fsm::volume::VolumeDriverKind::BlockUblk,
                size_mib: 16,
                epoch: 1,
                durable_lsn: 0,
                shared_posix: None,
                forked_from: None,
            }),
            ..mabox_control::MountSpec::default()
        };
        let vols_root = rt.volumes_root();
        let (ro_path, ro_cfg, is_ro) =
            AppleVzRuntime::prepare_volume_mount(&vols_root, "acme", &ro_vol).expect("ro vol");
        assert!(is_ro);
        assert!(!ro_cfg.sync_full);
        assert!(ro_path.starts_with(&vols_root));
        assert!(rt.clone_volume("acme", "vol-ro", "vol-ro-copy").is_ok());
        assert!(rt.remove_volume("acme", "vol-ro").expect("rm block vol"));
        assert!(rt.remove_volume("acme", "vol-ro-copy").expect("rm copy"));
        assert!(!rt.remove_volume("acme", "vol-ro").expect("rm absent"));

        ro_vol.volume.as_mut().expect("v").driver =
            mabox_core::fsm::volume::VolumeDriverKind::SharedPosix;
        assert!(AppleVzRuntime::prepare_volume_mount(&vols_root, "acme", &ro_vol).is_err());

        // prepare_block_mount rejects missing source, clones ephemeral, and preserves read_only.
        let blk_sb = dir.join("blk-sb");
        fs::create_dir_all(&blk_sb).expect("blk sb");
        let blk_src = dir.join("blk-src.ext4");
        fs::write(&blk_src, b"disk").expect("blk src");
        let mut blk_mount = mabox_control::MountSpec {
            name: "blk".to_owned(),
            kind: MountKind::Block,
            source: dir.join("missing.ext4").display().to_string(),
            mount_path: "/mnt/blk".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::Ephemeral,
            ..mabox_control::MountSpec::default()
        };
        assert!(AppleVzRuntime::prepare_block_mount(&blk_sb, &blk_mount, 0).is_err());
        blk_mount.source = blk_src.display().to_string();
        let (ephem_path, ephem_cfg, ephem_ro) =
            AppleVzRuntime::prepare_block_mount(&blk_sb, &blk_mount, 0).expect("ephem blk");
        assert_eq!(ephem_path, blk_sb.join("block_0.ext4"));
        assert!(!ephem_ro && !ephem_cfg.sync_full);
        blk_mount.write_mode = MountWriteMode::ReadOnly;
        let (ro_blk_path, _, ro_blk) =
            AppleVzRuntime::prepare_block_mount(&blk_sb, &blk_mount, 1).expect("ro blk");
        assert_eq!(ro_blk_path, blk_src);
        assert!(ro_blk);

        // build_vz_override_block_mounts
        let data_disk = dir.join("data.ext4");
        let vol_disk = super::VzAttachedVolumeDisk {
            host_path: dir.join("vol.img"),
            mount_path: "/data".to_owned(),
            read_only: false,
            sync_full: true,
        };
        let mut blk_pol = SandboxPolicy::default();
        blk_pol.mounts.push(mabox_control::MountSpec {
            name: "b0".to_owned(),
            kind: MountKind::Block,
            mount_path: "/blk".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::ReadOnly,
            ..mabox_control::MountSpec::default()
        });
        let (disks_run, mounts_run) = super::build_vz_override_block_mounts(
            Some(&data_disk),
            std::slice::from_ref(&vol_disk),
            &blk_pol,
            false,
        );
        assert_eq!(disks_run.len(), 2);
        assert_eq!(mounts_run.len(), 2);
        assert!(mounts_run[0].read_only && !mounts_run[0].is_persistent_volume);
        assert_eq!(mounts_run[1].block_idx, 1);
        assert!(mounts_run[1].is_persistent_volume);
        let (_, mounts_skip) = super::build_vz_override_block_mounts(
            Some(&data_disk),
            std::slice::from_ref(&vol_disk),
            &blk_pol,
            true,
        );
        assert!(mounts_skip.is_empty());

        // should_start_vz_oci_service & should_use_vz_policy_mounts_on_restore & unmount cmd
        let mut svc_pol = SandboxPolicy::default();
        svc_pol
            .labels
            .insert("mabox.run_oci_entrypoint".to_owned(), "true".to_owned());
        assert!(super::should_start_vz_oci_service(
            VzGuestOs::Linux,
            false,
            &svc_pol
        ));
        assert!(!super::should_start_vz_oci_service(
            VzGuestOs::MacOs,
            false,
            &svc_pol
        ));
        assert!(!super::should_start_vz_oci_service(
            VzGuestOs::Linux,
            true,
            &svc_pol
        ));
        assert!(!super::should_start_vz_oci_service(
            VzGuestOs::Linux,
            false,
            &SandboxPolicy::default()
        ));

        assert!(super::should_use_vz_policy_mounts_on_restore(
            true, false, 0, 1
        ));
        assert!(!super::should_use_vz_policy_mounts_on_restore(
            false, false, 0, 1
        ));
        assert!(!super::should_use_vz_policy_mounts_on_restore(
            true, true, 0, 1
        ));
        assert!(!super::should_use_vz_policy_mounts_on_restore(
            true, false, 1, 1
        ));
        assert!(!super::should_use_vz_policy_mounts_on_restore(
            true, false, 0, 2
        ));

        assert!(
            super::build_vz_destroy_volume_unmount_cmd(
                VzGuestOs::MacOs,
                false,
                std::slice::from_ref(&vol_disk)
            )
            .is_none()
        );
        assert!(
            super::build_vz_destroy_volume_unmount_cmd(
                VzGuestOs::Linux,
                true,
                std::slice::from_ref(&vol_disk)
            )
            .is_none()
        );
        assert!(super::build_vz_destroy_volume_unmount_cmd(VzGuestOs::Linux, false, &[]).is_none());
        let umount = super::build_vz_destroy_volume_unmount_cmd(
            VzGuestOs::Linux,
            false,
            std::slice::from_ref(&vol_disk),
        )
        .expect("umount cmd");
        assert!(umount.contains("umount '/data'"));

        // materialize_restored_vz_volume_disks: in-place restore, fork to fresh path, and fork collision fallback.
        let cp_dir = dir.join("cp");
        let sb_dir = dir.join("sb-restore");
        fs::create_dir_all(&cp_dir).expect("mkdir cp");
        fs::create_dir_all(&sb_dir).expect("mkdir sb");
        fs::write(cp_dir.join("vol_0.img"), b"snap-vol").expect("write cp vol");
        let snap_disks = vec![
            super::VzSnapshottedDisk {
                file_name: "vol_0.img".to_owned(),
                mount_path: "/data".to_owned(),
                read_only: false,
                sync_full: true,
            },
            super::VzSnapshottedDisk {
                file_name: "missing.img".to_owned(),
                mount_path: "/skip".to_owned(),
                read_only: false,
                sync_full: false,
            },
        ];
        let mut rest_pol = SandboxPolicy::default();
        rest_pol
            .labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        rest_pol.mounts.push(mabox_control::MountSpec {
            name: "v0".to_owned(),
            kind: MountKind::Volume,
            mount_path: "/data".to_owned(),
            volume: Some(mabox_control::VolumeMountConfig {
                volume_id: "restored-vol".to_owned(),
                driver: mabox_core::fsm::volume::VolumeDriverKind::BlockUblk,
                size_mib: 16,
                epoch: 1,
                durable_lsn: 0,
                shared_posix: None,
                forked_from: None,
            }),
            ..mabox_control::MountSpec::default()
        });
        // Pre-seed the backing image so same-sandbox restore (`!is_fork`) is distinguished
        // from a fork colliding with an existing volume file.
        let existing_vol_path = vols_root.join("acme").join("restored-vol.img");
        fs::create_dir_all(existing_vol_path.parent().expect("parent")).expect("mkdir vol");
        fs::write(&existing_vol_path, b"old-vol").expect("seed old vol");
        let r1 = super::materialize_restored_vz_volume_disks(
            &cp_dir,
            &sb_dir,
            &vols_root,
            &rest_pol,
            &snap_disks,
            "sb-1",
            "sb-1",
        )
        .expect("restore in-place");
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].host_path, existing_vol_path);
        assert_eq!(fs::read(&r1[0].host_path).expect("read"), b"old-vol");

        // Same-sandbox restore (`!is_fork`) when the backing image does not yet exist clones it.
        let mut unseeded_pol = rest_pol.clone();
        unseeded_pol.mounts[0].volume.as_mut().expect("v").volume_id = "unseeded-vol".to_owned();
        let r1_unseeded = super::materialize_restored_vz_volume_disks(
            &cp_dir,
            &sb_dir,
            &vols_root,
            &unseeded_pol,
            &snap_disks,
            "sb-1",
            "sb-1",
        )
        .expect("restore unseeded in-place");
        assert_eq!(
            r1_unseeded[0].host_path,
            vols_root.join("acme").join("unseeded-vol.img")
        );
        assert_eq!(
            fs::read(&r1_unseeded[0].host_path).expect("read unseeded"),
            b"snap-vol"
        );

        // Fork to existing volume path falls back to local sandbox_dir/forked_vol_0.img.
        let r2 = super::materialize_restored_vz_volume_disks(
            &cp_dir,
            &sb_dir,
            &vols_root,
            &rest_pol,
            &snap_disks,
            "sb-2",
            "sb-1",
        )
        .expect("fork collision fallback");
        assert_eq!(r2[0].host_path, sb_dir.join("forked_vol_0.img"));

        // Fork to fresh volume ID materializes inside volumes_root.
        rest_pol.mounts[0].volume.as_mut().expect("v").volume_id = "fresh-fork-vol".to_owned();
        let r3 = super::materialize_restored_vz_volume_disks(
            &cp_dir,
            &sb_dir,
            &vols_root,
            &rest_pol,
            &snap_disks,
            "sb-3",
            "sb-1",
        )
        .expect("fork fresh path");
        assert!(r3[0].host_path.starts_with(&vols_root));

        // build_guest_mount_script read-only persistent volume mounts without mkfs.ext4.
        let ro_vol_script = build_guest_mount_script(
            &SandboxPolicy::default(),
            &[],
            false,
            &[super::VzBlockMount {
                block_idx: 0,
                mount_path: "/ro-vol".to_owned(),
                read_only: true,
                is_persistent_volume: true,
            }],
            false,
        )
        .expect("ro vol script");
        assert!(!ro_vol_script.contains("mkfs.ext4"));
        assert!(ro_vol_script.contains("-o ro,noatime,nodiratime"));

        // Error-path assertions on AppleVzRuntime methods (guard Ok(...) whole-body mutants).
        let sb_id = SandboxId::new("vz-missing").expect("id");
        let spec = SandboxSpec {
            image_ref: "oci://example/alpine:latest".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let cp = CheckpointRef::new("cp-1");
        assert!(rt.get_service_process_status(&sb_id, 128).is_err());
        assert!(
            rt.restore_internal(&sb_id, "sb-src", &cp, None, false)
                .is_err()
        );
        // Destroy on an evicted sandbox removes its evicted entry (kills destroy -> Ok(()) mutant).
        let evicted_dir = dir.join("evicted-sb");
        fs::create_dir_all(&evicted_dir).expect("evicted dir");
        rt.evicted.insert(
            sb_id.clone(),
            super::EvictedVzSandbox {
                checkpoint_id: cp.id.clone(),
                policy: SandboxPolicy::default(),
                sandbox_dir: evicted_dir,
            },
        );
        rt.destroy(&sb_id).expect("destroy evicted");
        assert!(!rt.evicted.contains_key(&sb_id));
        assert!(rt.snapshot(&sb_id, &cp).is_err());
        assert!(
            rt.live_disk_snapshot(&sb_id, &cp, &BTreeMap::new())
                .is_err()
        );
        assert!(
            rt.launch_with_policy_internal(&sb_id, &spec, &SandboxPolicy::default(), false)
                .is_err()
        );
        let df_spec: mabox_control::TemplateSpec = serde_json::from_value(serde_json::json!({
            "base_image": "",
            "dockerfile": {
                "content": "FROM alpine:3.20"
            }
        }))
        .expect("template spec");
        assert!(
            rt.build_template_with_parent("acme", "t1", 1, &df_spec, None)
                .is_err()
        );
        let mut net_pol = SandboxPolicy::default();
        assert_eq!(super::vz_mesh_vsock_port_for_policy(&net_pol), None);
        net_pol.network.private_network_id = Some("stack".to_owned());
        assert_eq!(
            super::vz_mesh_vsock_port_for_policy(&net_pol),
            Some(mabox_protocol::HOST_MESH_VSOCK_PORT)
        );
        assert!(
            include_str!("vz_helper.swift").contains(
                "withExtendedLifetime((vmDelegate, proxyListener, proxyDelegate, meshListener, meshDelegate, termSrc, intSrc, watchdogs))"
            ),
            "vz_helper.swift must extend meshListener and meshDelegate lifetime for process duration"
        );

        // Migration path helpers & restored volume attachment when live volume was imported without cp_vol.
        let cp_dir = rt.migration_checkpoint_dir("sb-1", "cp-1");
        assert!(cp_dir.ends_with(Path::new("sb-1").join("cp-1")));
        let vol_path = rt
            .migration_volume_path("acme", "data")
            .expect("vz migration volume path");
        assert!(vol_path.ends_with(Path::new("acme").join("data.img")));
        assert!(rt.migration_volume_path("../bad", "data").is_err());
        assert!(rt.migration_volume_path("acme", "../bad").is_err());

        let mig_cp = dir.join("mig-cp");
        let mig_sb = dir.join("mig-sb");
        let mig_vols = dir.join("mig-vols");
        fs::create_dir_all(&mig_cp).expect("mig_cp");
        fs::create_dir_all(&mig_sb).expect("mig_sb");
        let live_vol =
            crate::storage_mounts::resolve_persistent_volume_backing_path(&mig_vols, "acme", "v1");
        fs::create_dir_all(live_vol.parent().expect("parent")).expect("vol parent");
        fs::write(&live_vol, b"migrated-live-ext4").expect("write live_vol");

        let mut pol = SandboxPolicy::default();
        pol.labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        pol.mounts.push(mabox_control::MountSpec {
            name: "v1".to_owned(),
            kind: MountKind::Volume,
            source: "v1".to_owned(),
            mount_path: "/data".to_owned(),
            read_only: false,
            volume: Some(mabox_control::VolumeMountConfig {
                volume_id: "v1".to_owned(),
                size_mib: 64,
                driver: mabox_control::VolumeDriverKind::default(),
                epoch: 0,
                durable_lsn: 0,
                shared_posix: None,
                forked_from: None,
            }),
            ..mabox_control::MountSpec::default()
        });
        let snap_disks = vec![VzSnapshottedDisk {
            file_name: "vol_0.img".to_owned(),
            mount_path: "/data".to_owned(),
            read_only: false,
            sync_full: false,
        }];
        // 1. Non-fork with pre-imported live volume and absent cp_vol attaches live_vol directly.
        let attached = materialize_restored_vz_volume_disks(
            &mig_cp,
            &mig_sb,
            &mig_vols,
            &pol,
            &snap_disks,
            "sb-1",
            "sb-1",
        )
        .expect("attach migrated live vol");
        assert_eq!(attached.len(), 1);
        assert_eq!(attached[0].host_path, live_vol);

        // 2. Fork with absent cp_vol skips cleanly (must not share live_vol).
        let fork_attached = materialize_restored_vz_volume_disks(
            &mig_cp,
            &mig_sb,
            &mig_vols,
            &pol,
            &snap_disks,
            "sb-2",
            "sb-1",
        )
        .expect("fork absent cp_vol");
        assert!(fork_attached.is_empty());

        // 3. Non-fork when neither live_vol nor cp_vol exists skips cleanly.
        fs::remove_file(&live_vol).expect("rm live_vol");
        let missing_attached = materialize_restored_vz_volume_disks(
            &mig_cp,
            &mig_sb,
            &mig_vols,
            &pol,
            &snap_disks,
            "sb-1",
            "sb-1",
        )
        .expect("missing both");
        assert!(missing_attached.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
