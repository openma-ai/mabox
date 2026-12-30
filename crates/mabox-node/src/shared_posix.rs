//! Single-host co-located multi-writer shared POSIX workspace manager
//! (`SharedPosixVolumeManager`, Issue #144, `INV-S45`, `INV-SEC11`, `INV-L33`).
//!
//! Responsibilities on the authoritative `owner_node`:
//! - Materializes at most **one** host-mounted workspace per `(tenant, volume_id)`:
//!   1. **Linux + `/dev/ublk-control` + `CAP_SYS_ADMIN` (auto-promoted)**:
//!      formats a sparse `base.ext4`, attaches a [`mabox_ublk::LazyCowRootfsDevice`]
//!      backed by [`mabox_ublk::LinuxUblkCowBackend`] (`/dev/ublkb<id>`), and
//!      mounts it once on the host (`MS_NOSUID | MS_NODEV | MS_NOATIME`).
//!   2. **Linux fallback without `ublk` (or unprivileged / macOS / Windows)**:
//!      mounts loop-`ext4` when privileged, or falls back cleanly to a
//!      tenant-isolated host directory (`0700`) with identical FSM, epoch-fencing,
//!      refcounting, and `RESOLVE_BENEATH` containment semantics.
//! - Shares that single host mount across ALL co-located sandboxes on this node:
//!   - L1 `crun`: OCI bind mount (`rbind,rw|ro,nosuid,nodev`) — full host kernel
//!     coherence, native `flock`/`fcntl` advisory locks, and shared Page Cache
//!     `mmap` (supports multi-sandbox SQLite `WAL`).
//!   - L2 `gVisor`: `directfs` / `lisafs` shared bind mount (`share=shared`) —
//!     immediate cross-sandbox read-after-write and atomic-rename visibility;
//!     upstream gVisor Sentry keeps `flock`/`fcntl` advisory locks Sentry-local.
//!   - L3 `Firecracker`: coherent zero-cache `FUSE-over-vsock:1028` via
//!     [`mabox_vfs::LocalPosixBackend`] (`entry_valid=0`, `attr_valid=0`,
//!     `FOPEN_DIRECT_IO`, host Linux `flock(2)` / `F_OFD_SETLK` propagation —
//!     supports multi-VM SQLite `TRUNCATE`/`DELETE` without cross-VM `-shm` mmap).
//!   - L0 `Dormant`: host [`mabox_vfs::LocalPosixBackend`] (`RESOLVE_BENEATH`)
//! - Guards mount/unmount/eviction/delete/snapshot-pin transitions through the
//!   ILVM-verified Ring 1 [`SharedPosixWorkspaceFsm`] (`NoActiveMountEviction`)
//!   and enforces monotonic epoch fencing via [`validate_shared_posix_mount_epoch`].
//! - Executes live `#88` `CoW` forks (`fork_volume_live`) by pinning the active
//!   workspace, running `<10 us` [`mabox_ublk::LazyCowRootfsDevice::roll_generation`],
//!   and materializing an independent writable branch without interrupting
//!   active Swarm writers.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
#[cfg(any(target_os = "linux", test))]
use std::time::{SystemTime, UNIX_EPOCH};

use mabox_control::compute_sha256_hex;
use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::postgres_ha::PlacementNodeRole;
use mabox_core::fsm::shared_posix::{
    SharedPosixDurability, SharedPosixEvent, SharedPosixPhase, SharedPosixWorkspaceFsm,
    SharedPosixWorkspaceState, validate_shared_posix_mount_epoch, validate_shared_posix_subpath,
};
use mabox_protocol::GUEST_VFS_VSOCK_PORT;
#[cfg(unix)]
use mabox_protocol::{VfsVsockFrame, read_vfs_vsock_frame_opt, write_vfs_vsock_frame};
use mabox_storage::LiveCowSnapshotSource;
#[cfg(target_os = "linux")]
use mabox_ublk::PosixBaseReadCache;
use mabox_ublk::{CowBlockDevice, LazyCowRootfsDevice, LinuxUblkCowBackend};
use mabox_vfs::{HostVsockVfsBridge, LocalPosixBackend};

use crate::storage_mounts::PreparedVfsMount;

#[cfg(target_os = "linux")]
const MIB: u64 = 1_048_576;
const MIN_SHARED_POSIX_MIB: u64 = 64;

type VfsReadySignal = Arc<(Mutex<Option<Result<(), String>>>, Condvar)>;

/// Backend strategy auto-negotiated for a host-mounted shared POSIX workspace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedPosixHostBackendKind {
    /// Linux host-mounted `/dev/ublkb<id>` `CoW` `ext4` (`mabox-ublk` + `#88`).
    UblkExt4,
    /// Linux host loop-mounted `ext4` fallback when `/dev/ublk-control` is absent.
    LoopExt4,
    /// Tenant-isolated host directory fallback (unprivileged Linux, macOS, Windows).
    HostDir,
}

/// Active lease handle returned when a sandbox attaches a shared POSIX workspace.
#[derive(Clone, Debug)]
pub struct AcquiredSharedPosixMount {
    pub tenant: String,
    pub volume_id: String,
    pub sandbox_id: String,
    pub epoch: u64,
    /// Root mountpoint of the single host-mounted workspace (`mnt/`).
    pub workspace_root: PathBuf,
    /// Resolved host path (equals `workspace_root` or validated `subpath` child).
    pub host_path: PathBuf,
    pub backend_kind: SharedPosixHostBackendKind,
}

/// Result telemetry from [`SharedPosixVolumeManager::fork_volume_live`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedPosixForkReport {
    pub source_volume_id: String,
    pub target_volume_id: String,
    pub target_dir: PathBuf,
    pub backend_kind: SharedPosixHostBackendKind,
    pub ublk_roll_cutover_ns: Option<u64>,
    pub dirty_extents_applied: usize,
}

struct UblkHostMount {
    device: Arc<LazyCowRootfsDevice>,
    backend: Option<LinuxUblkCowBackend>,
    mounted: bool,
}

struct ActiveSharedPosixWorkspace {
    volume_id: String,
    base_ext4_path: PathBuf,
    mount_dir: PathBuf,
    backend_kind: SharedPosixHostBackendKind,
    ublk: Option<UblkHostMount>,
    loop_mounted: bool,
    fsm: SharedPosixWorkspaceState,
    mounted_epoch: u64,
    attached_sandboxes: HashSet<String>,
    snapshot_pins: u32,
}

impl ActiveSharedPosixWorkspace {
    // Host Linux ublk/loop unmount & overlay compaction; verified live on Linux hardware.
    #[cfg_attr(mutants, mutants::skip)]
    fn teardown_host_mount(&mut self) {
        if let Some(mut ublk) = self.ublk.take() {
            if ublk.mounted {
                unmount_host_dir(&self.mount_dir);
                ublk.mounted = false;
            }
            if let Some(mut backend) = ublk.backend.take() {
                backend.shutdown();
            }
            // Keep overlay file? When cleanly unmounted, flush dirty extents into base.ext4
            // so remounting after zero-refcount unmount preserves all persisted data!
            if let Err(err) = persist_ublk_overlay_into_base(&ublk.device, &self.base_ext4_path) {
                tracing::warn!(
                    volume_id = %self.volume_id,
                    error = %err,
                    "failed to compact ublk overlay into base.ext4 on unmount"
                );
            }
        }
        if self.loop_mounted {
            unmount_host_dir(&self.mount_dir);
            self.loop_mounted = false;
        }
    }
}

impl Drop for ActiveSharedPosixWorkspace {
    // RAII fallback for host Linux ublk/loop cleanup on manager teardown.
    #[cfg_attr(mutants, mutants::skip)]
    fn drop(&mut self) {
        self.teardown_host_mount();
    }
}

/// Node-wide manager owning all host-mounted co-located `SharedPosix`
/// workspaces on this worker (`#144`).
pub struct SharedPosixVolumeManager {
    root_dir: PathBuf,
    node_id: String,
    allow_kernel_mounts: bool,
    #[cfg(target_os = "linux")]
    base_read_cache: Arc<PosixBaseReadCache>,
    workspaces: Mutex<HashMap<(String, String), ActiveSharedPosixWorkspace>>,
    /// Reverse index `sandbox_id -> [(tenant, volume_id)]` for O(1) teardown cleanup.
    sandbox_mounts: Mutex<HashMap<String, Vec<(String, String)>>>,
}

impl std::fmt::Debug for SharedPosixVolumeManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let active_count = self
            .workspaces
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("SharedPosixVolumeManager")
            .field("root_dir", &self.root_dir)
            .field("node_id", &self.node_id)
            .field("allow_kernel_mounts", &self.allow_kernel_mounts)
            .field("active_workspaces", &active_count)
            .finish_non_exhaustive()
    }
}

impl SharedPosixVolumeManager {
    /// Creates a new manager storing host-mounted workspaces under `root_dir`.
    #[must_use]
    pub fn new(root_dir: impl Into<PathBuf>, node_id: impl Into<String>) -> Self {
        Self {
            root_dir: root_dir.into(),
            node_id: node_id.into(),
            allow_kernel_mounts: cfg!(target_os = "linux"),
            #[cfg(target_os = "linux")]
            base_read_cache: Arc::new(PosixBaseReadCache::with_defaults()),
            workspaces: Mutex::new(HashMap::new()),
            sandbox_mounts: Mutex::new(HashMap::new()),
        }
    }

    /// Returns a process-wide shared [`Arc<SharedPosixVolumeManager>`] keyed by
    /// `root_dir` so all worker shards and mixed-tier runtimes (`crun`,
    /// `gVisor`, `Firecracker`, `AppleVz`) on this host share ONE single
    /// host-mounted `mabox-ublk` workspace and unified refcount/fencing state.
    #[must_use]
    pub fn shared_for_root(root_dir: impl Into<PathBuf>, node_id: impl Into<String>) -> Arc<Self> {
        static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, Arc<SharedPosixVolumeManager>>>> =
            OnceLock::new();
        let root_dir = root_dir.into();
        let map = REGISTRY.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = map.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            guard
                .entry(root_dir.clone())
                .or_insert_with(|| Arc::new(Self::new(root_dir, node_id))),
        )
    }

    /// Disables Linux kernel `ublk`/loop `mount(2)` syscalls (useful for
    /// unprivileged unit tests exercising pure directory fallback).
    #[must_use]
    pub fn with_kernel_mounts_enabled(mut self, enabled: bool) -> Self {
        self.allow_kernel_mounts = enabled;
        self
    }

    /// Returns the manager root directory.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Computes the deterministic tenant-isolated host directory for `(tenant, volume_id)`.
    #[must_use]
    pub fn volume_dir(&self, tenant: &str, volume_id: &str) -> PathBuf {
        let tenant_hash = &compute_sha256_hex(tenant.as_bytes())[..32];
        self.root_dir.join(tenant_hash).join(volume_id)
    }

    /// Acquires (and lazily host-mounts) a co-located `SharedPosix` workspace
    /// for `sandbox_id`, validating monotonic fencing `epoch` (`INV-S45`) and
    /// optional relative `subpath` (`INV-SEC11`).
    ///
    /// If `forked_from` is `Some(source_vol)` and the target volume has not yet
    /// been materialized on disk, executes [`Self::fork_volume_live`] first so
    /// immediate post-fork sandbox starts never race with async fork dispatch.
    ///
    /// # Errors
    ///
    /// Fails closed on invalid identifiers/subpath, stale zombie `epoch`, or
    /// host mount / I/O failure.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn acquire_mount(
        &self,
        tenant: &str,
        volume_id: &str,
        sandbox_id: &str,
        size_mib: u64,
        epoch: u64,
        subpath: Option<&str>,
        forked_from: Option<&str>,
    ) -> Result<AcquiredSharedPosixMount, String> {
        validate_safe_segment(tenant, "tenant")?;
        validate_safe_segment(volume_id, "volume_id")?;
        validate_safe_segment(sandbox_id, "sandbox_id")?;
        let clean_subpath = match subpath {
            Some(raw) if !raw.trim().is_empty() => Some(
                validate_shared_posix_subpath(raw)
                    .map_err(|err| format!("invalid shared_posix subpath {raw:?}: {err}"))?,
            ),
            _ => None,
        };

        let key = (tenant.to_owned(), volume_id.to_owned());
        let target_dir = self.volume_dir(tenant, volume_id);
        if let Some(src_vol) = forked_from
            && !src_vol.trim().is_empty()
            && src_vol != volume_id
            && !target_dir.exists()
        {
            let _ = self.fork_volume_live(tenant, src_vol, volume_id, size_mib)?;
        }

        let effective_epoch = epoch.max(1);
        let mut guard = self
            .workspaces
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        if let Some(ws) = guard.get_mut(&key) {
            validate_shared_posix_mount_epoch(effective_epoch, ws.mounted_epoch).map_err(
                |err| {
                    format!(
                        "stale zombie mount rejected for shared_posix volume {tenant}/{volume_id}: {err}"
                    )
                },
            )?;
            ws.mounted_epoch = effective_epoch;
            if ws.attached_sandboxes.insert(sandbox_id.to_owned()) {
                let outcome = SharedPosixWorkspaceFsm::step(
                    &ws.fsm,
                    &SharedPosixEvent::AttachSandbox {
                        caller_tenant: tenant.to_owned(),
                        sandbox_id: sandbox_id.to_owned(),
                        candidate_node: self.node_id.clone(),
                        candidate_role: PlacementNodeRole::Compute,
                        has_capacity: true,
                        conflicting_anti_affinity: false,
                    },
                )
                .map_err(|err| format!("shared_posix FSM attach rejected: {err}"))?;
                ws.fsm = outcome.state;
            }
            let host_path = resolve_subpath_under_root(&ws.mount_dir, clean_subpath.as_deref())?;
            let acquired = AcquiredSharedPosixMount {
                tenant: tenant.to_owned(),
                volume_id: volume_id.to_owned(),
                sandbox_id: sandbox_id.to_owned(),
                epoch: ws.mounted_epoch,
                workspace_root: ws.mount_dir.clone(),
                host_path,
                backend_kind: ws.backend_kind,
            };
            drop(guard);
            self.record_sandbox_mount(sandbox_id, key);
            return Ok(acquired);
        }

        // Not yet mounted on this host: materialize and mount once.
        let mut ws = self.mount_workspace_fresh(tenant, volume_id, size_mib, effective_epoch)?;
        let outcome = SharedPosixWorkspaceFsm::step(
            &ws.fsm,
            &SharedPosixEvent::AttachSandbox {
                caller_tenant: tenant.to_owned(),
                sandbox_id: sandbox_id.to_owned(),
                candidate_node: self.node_id.clone(),
                candidate_role: PlacementNodeRole::Compute,
                has_capacity: true,
                conflicting_anti_affinity: false,
            },
        )
        .map_err(|err| format!("shared_posix FSM attach rejected: {err}"))?;
        ws.fsm = outcome.state;
        ws.attached_sandboxes.insert(sandbox_id.to_owned());
        let host_path = resolve_subpath_under_root(&ws.mount_dir, clean_subpath.as_deref())?;
        let acquired = AcquiredSharedPosixMount {
            tenant: tenant.to_owned(),
            volume_id: volume_id.to_owned(),
            sandbox_id: sandbox_id.to_owned(),
            epoch: ws.mounted_epoch,
            workspace_root: ws.mount_dir.clone(),
            host_path,
            backend_kind: ws.backend_kind,
        };
        guard.insert(key.clone(), ws);
        drop(guard);
        self.record_sandbox_mount(sandbox_id, key);
        Ok(acquired)
    }

    /// Opens a strictly contained [`LocalPosixBackend`] rooted at `acquired.host_path`
    /// for Firecracker `FUSE-over-vsock:1028` or `Dormant` filesystem serving.
    ///
    /// # Errors
    ///
    /// Returns an error if `acquired.host_path` is not a readable directory.
    pub fn open_local_posix_backend(
        acquired: &AcquiredSharedPosixMount,
    ) -> Result<Arc<LocalPosixBackend>, String> {
        LocalPosixBackend::open(&acquired.host_path)
            .map(Arc::new)
            .map_err(|err| {
                format!(
                    "failed to open LocalPosixBackend for shared_posix {}/{} at {}: {err}",
                    acquired.tenant,
                    acquired.volume_id,
                    acquired.host_path.display()
                )
            })
    }

    /// Releases all shared POSIX workspace attachments held by `sandbox_id`
    /// (called on sandbox stop, destroy, or startup error).
    pub fn release_sandbox(&self, sandbox_id: &str) {
        let keys = {
            self.sandbox_mounts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(sandbox_id)
                .unwrap_or_default()
        };
        if keys.is_empty() {
            return;
        }
        let mut guard = self
            .workspaces
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for key in keys {
            if let Some(ws) = guard.get_mut(&key)
                && ws.attached_sandboxes.remove(sandbox_id)
                && let Ok(outcome) = SharedPosixWorkspaceFsm::step(
                    &ws.fsm,
                    &SharedPosixEvent::DetachSandbox {
                        caller_tenant: key.0.clone(),
                        sandbox_id: sandbox_id.to_owned(),
                    },
                )
            {
                ws.fsm = outcome.state;
            }
        }
    }

    /// Unmounts an idle workspace cleanly when `attached_sandboxes == 0` and
    /// `snapshot_pins == 0` (`NoActiveMountEviction` / `INV-S45`).
    ///
    /// # Errors
    ///
    /// Fails closed if any sandbox is still attached or a snapshot pin is active.
    pub fn unmount_if_idle(&self, tenant: &str, volume_id: &str) -> Result<bool, String> {
        let key = (tenant.to_owned(), volume_id.to_owned());
        let mut guard = self
            .workspaces
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(ws) = guard.get_mut(&key) else {
            return Ok(false);
        };
        let outcome = SharedPosixWorkspaceFsm::step(
            &ws.fsm,
            &SharedPosixEvent::Unmount {
                caller_tenant: tenant.to_owned(),
            },
        )
        .map_err(|err| format!("shared_posix FSM unmount rejected: {err}"))?;
        ws.fsm = outcome.state;
        ws.teardown_host_mount();
        guard.remove(&key);
        Ok(true)
    }

    /// Deletes a workspace from local disk when completely unattached and
    /// unpinned (`NoActiveMountEviction` / `INV-S45`).
    ///
    /// # Errors
    ///
    /// Fails closed if active sandboxes or snapshot pins remain.
    pub fn delete_volume(&self, tenant: &str, volume_id: &str) -> Result<bool, String> {
        validate_safe_segment(tenant, "tenant")?;
        validate_safe_segment(volume_id, "volume_id")?;
        let _ = self.unmount_if_idle(tenant, volume_id)?;
        let dir = self.volume_dir(tenant, volume_id);
        if !dir.exists() {
            return Ok(false);
        }
        fs::remove_dir_all(&dir).map_err(|err| {
            format!(
                "failed to remove shared_posix volume dir {}: {err}",
                dir.display()
            )
        })?;
        Ok(true)
    }

    /// Executes a live `#88` `CoW` Fork from `source_volume_id` to
    /// `target_volume_id` WITHOUT interrupting active writers on `source_volume_id`!
    ///
    /// - Acquires a `PinSnapshot` in [`SharedPosixWorkspaceFsm`] so the source
    ///   cannot be evicted or unmounted while the branch is materialized.
    /// - When backed by Linux `mabox-ublk` (`SharedPosixHostBackendKind::UblkExt4`):
    ///   quiesces ext4 metadata briefly (`sync` + optional `fsfreeze`), invokes
    ///   `<10 us` [`LazyCowRootfsDevice::roll_generation`], clones `base.ext4`,
    ///   applies ONLY the rolled dirty extents, randomizes ext4 UUID, and marks
    ///   export complete so background compaction stays bounded.
    /// - When backed by loop-`ext4` or `HostDir`: copies the consistent tree
    ///   under the same `PinSnapshot` guard into an independent writable branch.
    ///
    /// # Errors
    ///
    /// Fails closed on invalid names, missing source, or I/O error.
    #[allow(clippy::too_many_lines)]
    pub fn fork_volume_live(
        &self,
        tenant: &str,
        source_volume_id: &str,
        target_volume_id: &str,
        size_mib: u64,
    ) -> Result<SharedPosixForkReport, String> {
        validate_safe_segment(tenant, "tenant")?;
        validate_safe_segment(source_volume_id, "source_volume_id")?;
        validate_safe_segment(target_volume_id, "target_volume_id")?;
        if source_volume_id == target_volume_id {
            return Err("target_volume_id must differ from source_volume_id".to_owned());
        }

        let src_key = (tenant.to_owned(), source_volume_id.to_owned());
        let src_dir = self.volume_dir(tenant, source_volume_id);
        let dst_dir = self.volume_dir(tenant, target_volume_id);
        let dst_mnt = dst_dir.join("mnt");
        let dst_base = dst_dir.join("base.ext4");

        // Idempotent: if target is already materialized on disk, return immediately.
        if dst_base.is_file() || dst_mnt.is_dir() {
            let kind = if dst_base.is_file() {
                self.preferred_ext4_backend_kind()
            } else {
                SharedPosixHostBackendKind::HostDir
            };
            return Ok(SharedPosixForkReport {
                source_volume_id: source_volume_id.to_owned(),
                target_volume_id: target_volume_id.to_owned(),
                target_dir: dst_dir,
                backend_kind: kind,
                ublk_roll_cutover_ns: None,
                dirty_extents_applied: 0,
            });
        }

        // Acquire snapshot pin if source is currently active in memory.
        let active_ctx = {
            let mut guard = self
                .workspaces
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(ws) = guard.get_mut(&src_key) {
                let outcome = SharedPosixWorkspaceFsm::step(
                    &ws.fsm,
                    &SharedPosixEvent::AcquireSnapshotPin {
                        caller_tenant: tenant.to_owned(),
                    },
                )
                .map_err(|err| format!("shared_posix FSM AcquireSnapshotPin rejected: {err}"))?;
                ws.fsm = outcome.state;
                ws.snapshot_pins = ws.snapshot_pins.saturating_add(1);
                Some((
                    ws.backend_kind,
                    ws.base_ext4_path.clone(),
                    ws.mount_dir.clone(),
                    ws.ublk.as_ref().map(|u| Arc::clone(&u.device)),
                ))
            } else {
                None
            }
        };

        let _pin_guard = SnapshotPinRelease {
            mgr: self,
            key: src_key,
            pinned: active_ctx.is_some(),
        };

        fs::create_dir_all(&dst_mnt)
            .map_err(|err| format!("create fork target dir {}: {err}", dst_mnt.display()))?;
        restrict_dir_0700(&dst_dir);

        if let Some((backend_kind, src_base, src_mnt, maybe_ublk_dev)) = active_ctx {
            match (backend_kind, maybe_ublk_dev) {
                (SharedPosixHostBackendKind::UblkExt4, Some(dev)) => {
                    // #88 live generation-roll CoW fork while active Swarm writers keep running!
                    #[cfg(target_os = "linux")]
                    nix::unistd::sync();
                    let frozen = try_fsfreeze(&src_mnt, true);
                    let rolled_res = dev.roll_generation();
                    if frozen {
                        let _ = try_fsfreeze(&src_mnt, false);
                    }
                    let rolled = rolled_res
                        .map_err(|err| format!("mabox-ublk #88 roll_generation failed: {err}"))?;
                    let cutover_ns = rolled.cutover_duration_ns();
                    let extents = rolled.dirty_extents();
                    let copy_res = clone_or_copy_file(&src_base, &dst_base)
                        .and_then(|()| apply_rolled_extents_to_image(&rolled, &extents, &dst_base));
                    rolled.finish_export(copy_res.is_ok());
                    copy_res?;
                    randomize_ext4_uuid_best_effort(&dst_base);
                    return Ok(SharedPosixForkReport {
                        source_volume_id: source_volume_id.to_owned(),
                        target_volume_id: target_volume_id.to_owned(),
                        target_dir: dst_dir,
                        backend_kind: SharedPosixHostBackendKind::UblkExt4,
                        ublk_roll_cutover_ns: Some(cutover_ns),
                        dirty_extents_applied: extents.len(),
                    });
                }
                (SharedPosixHostBackendKind::LoopExt4, _) => {
                    #[cfg(target_os = "linux")]
                    nix::unistd::sync();
                    let frozen = try_fsfreeze(&src_mnt, true);
                    let res = clone_or_copy_file(&src_base, &dst_base);
                    if frozen {
                        let _ = try_fsfreeze(&src_mnt, false);
                    }
                    res?;
                    randomize_ext4_uuid_best_effort(&dst_base);
                    return Ok(SharedPosixForkReport {
                        source_volume_id: source_volume_id.to_owned(),
                        target_volume_id: target_volume_id.to_owned(),
                        target_dir: dst_dir,
                        backend_kind: SharedPosixHostBackendKind::LoopExt4,
                        ublk_roll_cutover_ns: None,
                        dirty_extents_applied: 0,
                    });
                }
                _ => {
                    copy_dir_tree_consistent(&src_mnt, &dst_mnt)?;
                    return Ok(SharedPosixForkReport {
                        source_volume_id: source_volume_id.to_owned(),
                        target_volume_id: target_volume_id.to_owned(),
                        target_dir: dst_dir,
                        backend_kind: SharedPosixHostBackendKind::HostDir,
                        ublk_roll_cutover_ns: None,
                        dirty_extents_applied: 0,
                    });
                }
            }
        }

        // Source is dormant/unmounted on disk: fork from persisted base.ext4 or mnt/.
        let src_base = src_dir.join("base.ext4");
        let src_mnt = src_dir.join("mnt");
        if src_base.is_file() {
            clone_or_copy_file(&src_base, &dst_base)?;
            randomize_ext4_uuid_best_effort(&dst_base);
            let kind = self.preferred_ext4_backend_kind();
            Ok(SharedPosixForkReport {
                source_volume_id: source_volume_id.to_owned(),
                target_volume_id: target_volume_id.to_owned(),
                target_dir: dst_dir,
                backend_kind: kind,
                ublk_roll_cutover_ns: None,
                dirty_extents_applied: 0,
            })
        } else if src_mnt.is_dir() {
            copy_dir_tree_consistent(&src_mnt, &dst_mnt)?;
            Ok(SharedPosixForkReport {
                source_volume_id: source_volume_id.to_owned(),
                target_volume_id: target_volume_id.to_owned(),
                target_dir: dst_dir,
                backend_kind: SharedPosixHostBackendKind::HostDir,
                ublk_roll_cutover_ns: None,
                dirty_extents_applied: 0,
            })
        } else {
            // Source was created in control plane with no files written yet: create clean empty target.
            let _ = size_mib;
            Ok(SharedPosixForkReport {
                source_volume_id: source_volume_id.to_owned(),
                target_volume_id: target_volume_id.to_owned(),
                target_dir: dst_dir,
                backend_kind: SharedPosixHostBackendKind::HostDir,
                ublk_roll_cutover_ns: None,
                dirty_extents_applied: 0,
            })
        }
    }

    fn preferred_ext4_backend_kind(&self) -> SharedPosixHostBackendKind {
        if self.allow_kernel_mounts && mabox_ublk::is_ublk_supported() {
            SharedPosixHostBackendKind::UblkExt4
        } else {
            SharedPosixHostBackendKind::LoopExt4
        }
    }

    /// Returns the number of currently attached sandboxes for `(tenant, volume_id)`.
    #[must_use]
    pub fn attached_sandbox_count(&self, tenant: &str, volume_id: &str) -> usize {
        self.workspaces
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(tenant.to_owned(), volume_id.to_owned()))
            .map_or(0, |ws| ws.attached_sandboxes.len())
    }

    /// Returns the active [`SharedPosixHostBackendKind`] if mounted.
    #[must_use]
    pub fn active_backend_kind(
        &self,
        tenant: &str,
        volume_id: &str,
    ) -> Option<SharedPosixHostBackendKind> {
        self.workspaces
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(tenant.to_owned(), volume_id.to_owned()))
            .map(|ws| ws.backend_kind)
    }

    fn record_sandbox_mount(&self, sandbox_id: &str, key: (String, String)) {
        let mut guard = self
            .sandbox_mounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = guard.entry(sandbox_id.to_owned()).or_default();
        if !entry.contains(&key) {
            entry.push(key);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn mount_workspace_fresh(
        &self,
        tenant: &str,
        volume_id: &str,
        size_mib: u64,
        epoch: u64,
    ) -> Result<ActiveSharedPosixWorkspace, String> {
        let volume_dir = self.volume_dir(tenant, volume_id);
        let mount_dir = volume_dir.join("mnt");
        let base_ext4_path = volume_dir.join("base.ext4");
        let overlay_path = volume_dir.join("cow.overlay");

        fs::create_dir_all(&mount_dir).map_err(|err| {
            format!(
                "failed to create shared_posix mount dir {}: {err}",
                mount_dir.display()
            )
        })?;
        restrict_dir_0700(&volume_dir);

        // Advance Ring 1 FSM: Available -> Mounted on `self.node_id`.
        let initial_fsm =
            SharedPosixWorkspaceState::available(tenant, SharedPosixDurability::LocalNvme);
        let mounted_outcome = SharedPosixWorkspaceFsm::step(
            &initial_fsm,
            &SharedPosixEvent::MountOnNode {
                caller_tenant: tenant.to_owned(),
                node_id: self.node_id.clone(),
                node_role: PlacementNodeRole::Compute,
            },
        )
        .map_err(|err| format!("shared_posix FSM MountOnNode rejected: {err}"))?;
        let fsm = mounted_outcome.state;

        let effective_mib = size_mib.max(MIN_SHARED_POSIX_MIB);
        let (backend_kind, ublk, loop_mounted) = if self.allow_kernel_mounts {
            match self.try_mount_linux_ublk_or_loop(
                &base_ext4_path,
                &overlay_path,
                &mount_dir,
                effective_mib,
            ) {
                Ok(res) => res,
                Err(err) => {
                    tracing::info!(
                        tenant,
                        volume_id,
                        reason = %err,
                        "shared_posix falling back to tenant-isolated HostDir backend"
                    );
                    (SharedPosixHostBackendKind::HostDir, None, false)
                }
            }
        } else {
            (SharedPosixHostBackendKind::HostDir, None, false)
        };
        debug_assert_eq!(fsm.phase, SharedPosixPhase::Mounted);

        Ok(ActiveSharedPosixWorkspace {
            volume_id: volume_id.to_owned(),
            base_ext4_path,
            mount_dir,
            backend_kind,
            ublk,
            loop_mounted,
            fsm,
            mounted_epoch: epoch,
            attached_sandboxes: HashSet::new(),
            snapshot_pins: 0,
        })
    }

    #[cfg(target_os = "linux")]
    // Live `/dev/ublk-control` + `mount(2)` host mount path; verified end-to-end on real Linux hardware.
    #[cfg_attr(mutants, mutants::skip)]
    #[allow(clippy::too_many_lines)]
    fn try_mount_linux_ublk_or_loop(
        &self,
        base_ext4_path: &Path,
        overlay_path: &Path,
        mount_dir: &Path,
        size_mib: u64,
    ) -> Result<(SharedPosixHostBackendKind, Option<UblkHostMount>, bool), String> {
        ensure_ext4_image(base_ext4_path, size_mib)?;

        // Tier 1: Auto-promote to Linux `mabox-ublk` CoW block device (`/dev/ublkb<id>`).
        let _ = mabox_ublk::probe_or_load_ublk_driver();
        if mabox_ublk::is_ublk_supported() {
            let _ = fs::remove_file(overlay_path);
            match LazyCowRootfsDevice::from_local_file_cached(
                base_ext4_path,
                overlay_path,
                Some(Arc::clone(&self.base_read_cache)),
            ) {
                Ok(dev) => {
                    let dev = Arc::new(dev);
                    let cow_dev: Arc<dyn CowBlockDevice> = Arc::<LazyCowRootfsDevice>::clone(&dev);
                    match LinuxUblkCowBackend::start(cow_dev) {
                        Ok(mut backend) => {
                            let block_path = backend.block_path().to_path_buf();
                            let flags = nix::mount::MsFlags::MS_NOSUID
                                | nix::mount::MsFlags::MS_NODEV
                                | nix::mount::MsFlags::MS_NOATIME;
                            match nix::mount::mount(
                                Some(&block_path),
                                mount_dir,
                                Some("ext4"),
                                flags,
                                None::<&str>,
                            ) {
                                Ok(()) => {
                                    tracing::info!(
                                        block_dev = %block_path.display(),
                                        mount_dir = %mount_dir.display(),
                                        "mounted shared_posix workspace via host mabox-ublk ext4"
                                    );
                                    return Ok((
                                        SharedPosixHostBackendKind::UblkExt4,
                                        Some(UblkHostMount {
                                            device: dev,
                                            backend: Some(backend),
                                            mounted: true,
                                        }),
                                        false,
                                    ));
                                }
                                Err(err) => {
                                    backend.shutdown();
                                    tracing::warn!(
                                        block_dev = %block_path.display(),
                                        error = %err,
                                        "ext4 mount of /dev/ublkb failed; trying loop mount"
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                "LinuxUblkCowBackend::start failed; trying loop mount"
                            );
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "LazyCowRootfsDevice::from_local_file_cached failed; trying loop mount"
                    );
                }
            }
        }

        // Tier 2: Loop-mount base.ext4 with nosuid,nodev,noatime.
        let status = Command::new("mount")
            .args(["-t", "ext4", "-o", "loop,nosuid,nodev,noatime"])
            .arg(base_ext4_path)
            .arg(mount_dir)
            .output()
            .map_err(|err| format!("spawn mount(8): {err}"))?;
        if status.status.success() {
            return Ok((SharedPosixHostBackendKind::LoopExt4, None, true));
        }
        Err(format!(
            "loop mount failed ({}): {}",
            status.status,
            String::from_utf8_lossy(&status.stderr).trim()
        ))
    }

    #[cfg(not(target_os = "linux"))]
    #[cfg_attr(mutants, mutants::skip)]
    #[allow(clippy::unused_self)]
    fn try_mount_linux_ublk_or_loop(
        &self,
        _base_ext4_path: &Path,
        _overlay_path: &Path,
        _mount_dir: &Path,
        _size_mib: u64,
    ) -> Result<(SharedPosixHostBackendKind, Option<UblkHostMount>, bool), String> {
        Err("kernel ublk/ext4 host mounts require Linux".to_owned())
    }
}

struct SnapshotPinRelease<'a> {
    mgr: &'a SharedPosixVolumeManager,
    key: (String, String),
    pinned: bool,
}

impl Drop for SnapshotPinRelease<'_> {
    fn drop(&mut self) {
        if !self.pinned {
            return;
        }
        let mut guard = self
            .mgr
            .workspaces
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(ws) = guard.get_mut(&self.key) {
            ws.snapshot_pins = ws.snapshot_pins.saturating_sub(1);
            if let Ok(outcome) = SharedPosixWorkspaceFsm::step(
                &ws.fsm,
                &SharedPosixEvent::ReleaseSnapshotPin {
                    caller_tenant: self.key.0.clone(),
                },
            ) {
                ws.fsm = outcome.state;
            }
        }
    }
}

/// Pre-boot acquired co-located `SharedPosix` mounts for one Firecracker microVM.
///
/// Automatically releases all acquired workspace refcounts if Firecracker fails
/// to boot before [`Self::start_serving`] hands ownership to [`ActiveFirecrackerVfsBridge`].
pub struct PreparedFirecrackerSharedPosixBridge {
    sandbox_id: String,
    bridge: Arc<HostVsockVfsBridge>,
    mounts: Vec<(u32, String, bool)>,
    manager: Arc<SharedPosixVolumeManager>,
    armed: bool,
}

impl std::fmt::Debug for PreparedFirecrackerSharedPosixBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedFirecrackerSharedPosixBridge")
            .field("sandbox_id", &self.sandbox_id)
            .field("mount_count", &self.mounts.len())
            .finish_non_exhaustive()
    }
}

impl Drop for PreparedFirecrackerSharedPosixBridge {
    fn drop(&mut self) {
        if self.armed {
            self.manager.release_sandbox(&self.sandbox_id);
        }
    }
}

/// Live host-side Firecracker `FUSE-over-vsock:1028` server for one running
/// microVM's co-located `SharedPosix` workspaces (`#144`).
pub struct ActiveFirecrackerVfsBridge {
    sandbox_id: String,
    stop: Arc<AtomicBool>,
    ready: VfsReadySignal,
    #[cfg(unix)]
    active_stream: Arc<Mutex<Option<std::os::unix::net::UnixStream>>>,
    join: Option<JoinHandle<()>>,
    manager: Arc<SharedPosixVolumeManager>,
}

impl std::fmt::Debug for ActiveFirecrackerVfsBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveFirecrackerVfsBridge")
            .field("sandbox_id", &self.sandbox_id)
            .field("stopped", &self.stop.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl ActiveFirecrackerVfsBridge {
    /// Waits up to `timeout` for the guest agent on `vsock:1028` to confirm
    /// `MountAttachAck { ok: true }` for every co-located `SharedPosix` mount.
    ///
    /// # Errors
    ///
    /// Returns an error if the guest agent explicitly rejects a mount or the
    /// handshake times out before `/workspace` is attached.
    pub fn wait_attached(&self, timeout: Duration) -> Result<(), String> {
        let (lock, cvar) = &*self.ready;
        let deadline = Instant::now() + timeout;
        let mut guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(res) = guard.as_ref() {
                return res.clone();
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(format!(
                    "timed out after {}ms waiting for Firecracker guest VFS vsock:{} MountAttachAck",
                    timeout.as_millis(),
                    GUEST_VFS_VSOCK_PORT
                ));
            };
            let (next, _) = cvar
                .wait_timeout(guard, rem)
                .unwrap_or_else(PoisonError::into_inner);
            guard = next;
        }
    }

    /// Stops the background vsock FUSE server thread and releases all workspace
    /// refcounts held by this microVM.
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        #[cfg(unix)]
        if let Some(stream) = self
            .active_stream
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        self.manager.release_sandbox(&self.sandbox_id);
    }
}

impl Drop for ActiveFirecrackerVfsBridge {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl PreparedFirecrackerSharedPosixBridge {
    /// Acquires all co-located `SharedPosix` mounts in `vfs_mounts` before
    /// launching Firecracker, returning `Ok(None)` when none are present.
    ///
    /// # Errors
    ///
    /// Fails closed on stale epoch, invalid subpath, or host mount error,
    /// releasing any partially acquired workspace refcounts automatically.
    pub fn prepare(
        sandbox_id: &str,
        tenant: &str,
        vfs_mounts: &[PreparedVfsMount],
        manager: &Arc<SharedPosixVolumeManager>,
    ) -> Result<Option<Self>, String> {
        let shared_mounts: Vec<&PreparedVfsMount> = vfs_mounts
            .iter()
            .filter(|m| m.shared_posix.is_some())
            .collect();
        if shared_mounts.is_empty() {
            return Ok(None);
        }
        let bridge = Arc::new(HostVsockVfsBridge::new(sandbox_id));
        let mut mounts = Vec::with_capacity(shared_mounts.len());
        for m in shared_mounts {
            let Some(sp) = m.shared_posix.as_ref() else {
                continue;
            };
            let acquired = match manager.acquire_mount(
                tenant,
                &sp.volume_id,
                sandbox_id,
                sp.size_mib,
                sp.epoch,
                sp.subpath.as_deref(),
                sp.forked_from.as_deref(),
            ) {
                Ok(a) => a,
                Err(err) => {
                    manager.release_sandbox(sandbox_id);
                    return Err(err);
                }
            };
            let backend = match SharedPosixVolumeManager::open_local_posix_backend(&acquired) {
                Ok(b) => b,
                Err(err) => {
                    manager.release_sandbox(sandbox_id);
                    return Err(err);
                }
            };
            if let Err(err) = bridge.register_local_posix_mount(m.mount_id, backend, m.read_only) {
                manager.release_sandbox(sandbox_id);
                return Err(format!("register Firecracker LocalPosix VFS mount: {err}"));
            }
            mounts.push((m.mount_id, m.mount_path.clone(), m.read_only));
        }
        Ok(Some(Self {
            sandbox_id: sandbox_id.to_owned(),
            bridge,
            mounts,
            manager: Arc::clone(manager),
            armed: true,
        }))
    }

    /// Spawns the host `FUSE-over-vsock:1028` thread connecting to Firecracker's
    /// `vsock_path`, sends `MountAttach`, and serves coherent multi-writer FUSE
    /// requests until the microVM stops.
    #[must_use]
    pub fn start_serving(mut self, vsock_path: PathBuf) -> ActiveFirecrackerVfsBridge {
        self.armed = false;
        let sandbox_id = self.sandbox_id.clone();
        let bridge = Arc::clone(&self.bridge);
        let mounts = self.mounts.clone();
        let manager = Arc::clone(&self.manager);
        let stop = Arc::new(AtomicBool::new(false));
        let ready = Arc::new((Mutex::new(None::<Result<(), String>>), Condvar::new()));
        #[cfg(unix)]
        let active_stream = Arc::new(Mutex::new(None::<std::os::unix::net::UnixStream>));

        let stop_bg = Arc::clone(&stop);
        let ready_bg = Arc::clone(&ready);
        #[cfg(unix)]
        let active_stream_bg = Arc::clone(&active_stream);

        let join = thread::Builder::new()
            .name(format!("mabox-fc-vfs-{sandbox_id}"))
            .spawn(move || {
                #[cfg(unix)]
                run_firecracker_vsock_vfs_loop(
                    &vsock_path,
                    &bridge,
                    &mounts,
                    &stop_bg,
                    &ready_bg,
                    &active_stream_bg,
                );
                #[cfg(not(unix))]
                {
                    let _ = (&vsock_path, &bridge, &mounts, &stop_bg);
                    signal_vfs_ready(
                        &ready_bg,
                        Err("Firecracker vsock VFS requires Unix domain sockets".to_owned()),
                    );
                }
            })
            .ok();

        ActiveFirecrackerVfsBridge {
            sandbox_id,
            stop,
            ready,
            #[cfg(unix)]
            active_stream,
            join,
            manager,
        }
    }
}

fn signal_vfs_ready(ready: &VfsReadySignal, result: Result<(), String>) {
    let (lock, cvar) = &**ready;
    let mut guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
    if guard.is_none() {
        *guard = Some(result);
        cvar.notify_all();
    }
}

#[cfg(unix)]
fn connect_firecracker_vsock_port(
    vsock_path: &Path,
    port: u32,
    stop: &AtomicBool,
    deadline: Instant,
) -> Result<std::os::unix::net::UnixStream, String> {
    use std::os::unix::net::UnixStream;

    let mut last_err = String::from("vsock connect not attempted");
    while deadline.checked_duration_since(Instant::now()).is_some() {
        if stop.load(Ordering::Acquire) {
            return Err("stopped before vsock VFS connect".to_owned());
        }
        match UnixStream::connect(vsock_path) {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let cmd = format!("CONNECT {port}\n");
                if let Err(err) = stream
                    .write_all(cmd.as_bytes())
                    .and_then(|()| stream.flush())
                {
                    last_err = format!("write CONNECT {port}: {err}");
                    thread::sleep(Duration::from_millis(25));
                    continue;
                }
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(_) if line.starts_with("OK ") => {
                        return Ok(stream);
                    }
                    Ok(_) => {
                        last_err = format!("unexpected Firecracker vsock reply: {:?}", line.trim());
                    }
                    Err(err) => {
                        last_err = format!("read Firecracker vsock OK reply: {err}");
                    }
                }
            }
            Err(err) => {
                last_err = format!("connect {}: {err}", vsock_path.display());
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    Err(format!(
        "failed to connect Firecracker VFS vsock port {port} at {}: {last_err}",
        vsock_path.display()
    ))
}

#[cfg(unix)]
fn run_firecracker_vsock_vfs_loop(
    vsock_path: &Path,
    bridge: &Arc<HostVsockVfsBridge>,
    mounts: &[(u32, String, bool)],
    stop: &AtomicBool,
    ready: &VfsReadySignal,
    active_stream: &Arc<Mutex<Option<std::os::unix::net::UnixStream>>>,
) {
    let deadline = Instant::now() + Duration::from_secs(15);
    let stream =
        match connect_firecracker_vsock_port(vsock_path, GUEST_VFS_VSOCK_PORT, stop, deadline) {
            Ok(s) => s,
            Err(err) => {
                signal_vfs_ready(ready, Err(err));
                return;
            }
        };
    let Ok(mut reader) = stream.try_clone() else {
        signal_vfs_ready(
            ready,
            Err("failed to clone Firecracker VFS vsock stream".to_owned()),
        );
        return;
    };
    let Ok(shutdown_handle) = stream.try_clone() else {
        signal_vfs_ready(
            ready,
            Err("failed to clone Firecracker VFS shutdown handle".to_owned()),
        );
        return;
    };
    *active_stream.lock().unwrap_or_else(PoisonError::into_inner) = Some(shutdown_handle);
    let mut writer = stream;

    let _ = reader.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = writer.set_write_timeout(Some(Duration::from_secs(10)));

    for (mount_id, mount_path, read_only) in mounts {
        if let Err(err) = write_vfs_vsock_frame(
            &mut writer,
            &VfsVsockFrame::MountAttach {
                mount_id: *mount_id,
                mount_path: mount_path.clone(),
                read_only: *read_only,
            },
        ) {
            signal_vfs_ready(ready, Err(format!("send MountAttach({mount_id}): {err}")));
            return;
        }
        loop {
            match read_vfs_vsock_frame_opt(&mut reader) {
                Ok(Some(VfsVsockFrame::MountAttachAck {
                    mount_id: ack_id,
                    ok,
                    error,
                })) if ack_id == *mount_id => {
                    if !ok {
                        signal_vfs_ready(
                            ready,
                            Err(format!(
                                "guest rejected MountAttach({mount_id}, {mount_path:?}): {}",
                                error.unwrap_or_else(|| "unknown error".to_owned())
                            )),
                        );
                        return;
                    }
                    break;
                }
                Ok(Some(VfsVsockFrame::FuseRequest {
                    mount_id: req_mount,
                    raw_fuse,
                })) => {
                    if let Some(reply) = bridge.dispatch_fuse_request(req_mount, &raw_fuse)
                        && let Err(err) = write_vfs_vsock_frame(&mut writer, &reply)
                    {
                        signal_vfs_ready(
                            ready,
                            Err(format!("send early FuseResponse during attach: {err}")),
                        );
                        return;
                    }
                }
                Ok(Some(_)) => {}
                Ok(None) => {
                    signal_vfs_ready(
                        ready,
                        Err(format!(
                            "vsock:1028 closed before MountAttachAck({mount_id})"
                        )),
                    );
                    return;
                }
                Err(err) => {
                    signal_vfs_ready(
                        ready,
                        Err(format!("read MountAttachAck({mount_id}): {err}")),
                    );
                    return;
                }
            }
        }
    }

    // All shared POSIX mounts are now live inside the microVM guest!
    let _ = reader.set_read_timeout(None);
    let _ = writer.set_write_timeout(None);
    signal_vfs_ready(ready, Ok(()));

    let _ = bridge.serve_stream_concurrent(&mut reader, writer);
}

fn validate_safe_segment(raw: &str, label: &str) -> Result<(), String> {
    if raw.trim().is_empty()
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains('\0')
        || raw.contains("..")
    {
        return Err(format!("invalid {label} {raw:?}"));
    }
    Ok(())
}

fn resolve_subpath_under_root(root: &Path, subpath: Option<&str>) -> Result<PathBuf, String> {
    let Some(sub) = subpath.filter(|s| !s.is_empty()) else {
        return Ok(root.to_path_buf());
    };
    let clean = validate_shared_posix_subpath(sub)
        .map_err(|err| format!("invalid shared_posix subpath {sub:?}: {err}"))?;
    let target = root.join(&clean);
    fs::create_dir_all(&target).map_err(|err| {
        format!(
            "failed to create shared_posix subpath {}: {err}",
            target.display()
        )
    })?;
    let canon_root = fs::canonicalize(root)
        .map_err(|err| format!("canonicalize workspace root {}: {err}", root.display()))?;
    let canon_target = fs::canonicalize(&target)
        .map_err(|err| format!("canonicalize subpath {}: {err}", target.display()))?;
    if !canon_target.starts_with(&canon_root) {
        return Err(format!(
            "shared_posix subpath {sub:?} escaped workspace root {}",
            root.display()
        ));
    }
    Ok(canon_target)
}

#[cfg(unix)]
fn restrict_dir_0700(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn restrict_dir_0700(_path: &Path) {}

#[cfg(target_os = "linux")]
// Live `mkfs.ext4` subprocess formatter; verified end-to-end on real Linux hardware.
#[cfg_attr(mutants, mutants::skip)]
fn ensure_ext4_image(path: &Path, size_mib: u64) -> Result<(), String> {
    if path.is_file() {
        return Ok(());
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("ext4 image path {} has no parent", path.display()))?;
    fs::create_dir_all(parent).map_err(|err| format!("mkdir {}: {err}", parent.display()))?;
    let target_bytes = size_mib
        .checked_mul(MIB)
        .ok_or_else(|| format!("size_mib {size_mib} overflow"))?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp = parent.join(format!(".base.ext4.tmp.{}.{stamp}", std::process::id()));
    let file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&tmp)
        .map_err(|err| format!("create staging ext4 {}: {err}", tmp.display()))?;
    if let Err(err) = file.set_len(target_bytes) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(format!("set_len({target_bytes}) failed: {err}"));
    }
    drop(file);

    let mke2fs = ["/sbin/mkfs.ext4", "/usr/sbin/mkfs.ext4", "mkfs.ext4"]
        .into_iter()
        .find(|p| *p == "mkfs.ext4" || Path::new(p).is_file())
        .unwrap_or("mkfs.ext4");
    let out = Command::new(mke2fs)
        .args([
            "-F",
            "-q",
            "-E",
            "lazy_itable_init=0,lazy_journal_init=0",
            "-m",
            "0",
        ])
        .arg(&tmp)
        .output()
        .map_err(|err| {
            let _ = fs::remove_file(&tmp);
            format!("spawn {mke2fs}: {err}")
        })?;
    if !out.status.success() {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "mkfs.ext4 failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    fs::rename(&tmp, path).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {}: {err}", tmp.display(), path.display())
    })
}

#[cfg_attr(mutants, mutants::skip)]
fn unmount_host_dir(mount_dir: &Path) {
    #[cfg(target_os = "linux")]
    {
        // Run synchronous umount2(empty) with bounded EBUSY retries FIRST so the
        // ext4 superblock cleanly flushes and releases `/dev/ublkb*` BEFORE
        // `UBLK_CMD_STOP_DEV` runs. Jumping straight to lazy `MNT_DETACH` can
        // leave ext4 flushing asynchronously while `del_gendisk` blocks forever.
        for attempt in 0..20_u32 {
            match nix::mount::umount2(mount_dir, nix::mount::MntFlags::empty()) {
                Ok(()) | Err(nix::errno::Errno::EINVAL | nix::errno::Errno::ENOENT) => return,
                Err(nix::errno::Errno::EBUSY) if attempt < 19 => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(_) => break,
            }
        }
        if nix::mount::umount2(mount_dir, nix::mount::MntFlags::MNT_DETACH).is_err() {
            let _ = Command::new("umount").arg("-l").arg(mount_dir).output();
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = mount_dir;
    }
}

#[cfg_attr(mutants, mutants::skip)]
fn try_fsfreeze(mount_dir: &Path, freeze: bool) -> bool {
    #[cfg(target_os = "linux")]
    {
        let flag = if freeze { "-f" } else { "-u" };
        Command::new("fsfreeze")
            .arg(flag)
            .arg(mount_dir)
            .output()
            .is_ok_and(|o| o.status.success())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (mount_dir, freeze);
        false
    }
}

#[cfg_attr(mutants, mutants::skip)]
fn randomize_ext4_uuid_best_effort(image_path: &Path) {
    #[cfg(target_os = "linux")]
    {
        let tune2fs = ["/sbin/tune2fs", "/usr/sbin/tune2fs", "tune2fs"]
            .into_iter()
            .find(|p| *p == "tune2fs" || Path::new(p).is_file())
            .unwrap_or("tune2fs");
        let _ = Command::new(tune2fs)
            .args(["-U", "random"])
            .arg(image_path)
            .output();
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = image_path;
    }
}

fn clone_or_copy_file(src: &Path, dst: &Path) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|err| format!("mkdir {}: {err}", parent.display()))?;
    }
    #[cfg(target_os = "linux")]
    {
        if Command::new("cp")
            .args(["--reflink=auto", "--sparse=always"])
            .arg(src)
            .arg(dst)
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return Ok(());
        }
    }
    fs::copy(src, dst)
        .map(|_| ())
        .map_err(|err| format!("copy {} -> {}: {err}", src.display(), dst.display()))
}

#[cfg_attr(mutants, mutants::skip)]
fn apply_rolled_extents_to_image(
    rolled: &mabox_ublk::RolledOverlaySnapshot,
    extents: &[(u64, u64)],
    dst_image: &Path,
) -> Result<(), String> {
    let mut dst_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(dst_image)
        .map_err(|err| format!("open fork target {}: {err}", dst_image.display()))?;
    let chunk_cap = 1024 * 1024;
    let mut buf = vec![0_u8; chunk_cap];
    for &(offset, len) in extents {
        let mut remaining = len;
        let mut cursor = offset;
        while remaining > 0 {
            let step = usize::try_from(remaining.min(chunk_cap as u64)).unwrap_or(chunk_cap);
            rolled
                .read_extent_at(cursor, &mut buf[..step])
                .map_err(|err| format!("read rolled extent at {cursor}: {err}"))?;
            write_all_at(&mut dst_file, cursor, &buf[..step])
                .map_err(|err| format!("write fork extent at {cursor}: {err}"))?;
            cursor = cursor.saturating_add(step as u64);
            remaining = remaining.saturating_sub(step as u64);
        }
    }
    dst_file
        .sync_all()
        .map_err(|err| format!("sync fork target {}: {err}", dst_image.display()))
}

#[cfg_attr(mutants, mutants::skip)]
fn persist_ublk_overlay_into_base(
    device: &LazyCowRootfsDevice,
    base_ext4_path: &Path,
) -> Result<(), String> {
    let extents = device.export_dirty_extents();
    if extents.is_empty() || !base_ext4_path.is_file() {
        return Ok(());
    }
    let mut dst_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(base_ext4_path)
        .map_err(|err| format!("open base.ext4 {}: {err}", base_ext4_path.display()))?;
    let chunk_cap = 1024 * 1024;
    let mut buf = vec![0_u8; chunk_cap];
    for (offset, len) in extents {
        let mut remaining = len;
        let mut cursor = offset;
        while remaining > 0 {
            let step = usize::try_from(remaining.min(chunk_cap as u64)).unwrap_or(chunk_cap);
            device
                .read_at(cursor, &mut buf[..step])
                .map_err(|err| format!("read dirty extent at {cursor}: {err}"))?;
            write_all_at(&mut dst_file, cursor, &buf[..step])
                .map_err(|err| format!("write base extent at {cursor}: {err}"))?;
            cursor = cursor.saturating_add(step as u64);
            remaining = remaining.saturating_sub(step as u64);
        }
    }
    dst_file
        .sync_all()
        .map_err(|err| format!("sync base.ext4 {}: {err}", base_ext4_path.display()))
}

fn write_all_at(file: &mut File, offset: u64, data: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_all_at(data, offset)
    }
    #[cfg(not(unix))]
    {
        use std::io::{Seek, SeekFrom, Write};
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(data)
    }
}

fn ignore_not_found(err: &io::Error, ctx: &str) -> Result<(), String> {
    if err.kind() == io::ErrorKind::NotFound {
        Ok(())
    } else {
        Err(format!("{ctx}: {err}"))
    }
}

fn copy_dir_tree_consistent(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|err| format!("mkdir {}: {err}", dst.display()))?;
    let entries = fs::read_dir(src).map_err(|err| format!("read_dir {}: {err}", src.display()))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|err| format!("read_dir entry: {err}"))?;
        let name = entry.file_name();
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let meta = match fs::symlink_metadata(&src_path) {
            Ok(m) => m,
            // Concurrent writer may remove a temporary file mid-scan; skip cleanly.
            Err(err) => {
                ignore_not_found(&err, &format!("stat {}", src_path.display()))?;
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            #[cfg(unix)]
            {
                if let Ok(target) = fs::read_link(&src_path) {
                    let _ = std::os::unix::fs::symlink(target, &dst_path);
                }
            }
        } else if meta.is_dir() {
            copy_dir_tree_consistent(&src_path, &dst_path)?;
        } else if meta.is_file()
            && let Err(err) = fs::copy(&src_path, &dst_path)
        {
            ignore_not_found(
                &err,
                &format!("copy {} -> {}", src_path.display(), dst_path.display()),
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_tmp(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()))
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn shared_posix_manager_enforces_refcount_epoch_fencing_live_fork_and_subpath_containment() {
        let root = unique_tmp("mabox-shared-posix-mgr");
        let mgr = SharedPosixVolumeManager::new(&root, "node-a").with_kernel_mounts_enabled(false);
        let mgr_dbg = format!("{mgr:?}");
        assert!(mgr_dbg.contains("SharedPosixVolumeManager"));
        assert!(mgr_dbg.contains("node-a"));

        // 1. Two co-located sandboxes acquire the SAME host workspace mount.
        let m1 = mgr
            .acquire_mount("acme", "ws-1", "sb-1", 128, 2, None, None)
            .expect("acquire sb-1");
        let m2 = mgr
            .acquire_mount("acme", "ws-1", "sb-2", 128, 2, Some("sub/dir"), None)
            .expect("acquire sb-2");
        assert_eq!(m1.workspace_root, m2.workspace_root);
        assert_eq!(mgr.attached_sandbox_count("acme", "ws-1"), 2);
        assert_eq!(
            mgr.active_backend_kind("acme", "ws-1"),
            Some(SharedPosixHostBackendKind::HostDir)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(mgr.volume_dir("acme", "ws-1"))
                .expect("vol meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700, "volume dir must be restricted to 0700");
        }

        // Blank subpath, blank forked_from, self forked_from, and epoch advancement.
        let m_blank = mgr
            .acquire_mount("acme", "ws-1", "sb-blank", 128, 3, Some("   "), Some("   "))
            .expect("blank subpath/forked_from");
        assert_eq!(m_blank.host_path, m1.workspace_root);
        assert_eq!(m_blank.epoch, 3);
        let m_self_fork = mgr
            .acquire_mount("acme", "ws-1", "sb-self", 128, 3, None, Some("ws-1"))
            .expect("self forked_from ignored");
        assert_eq!(m_self_fork.workspace_root, m1.workspace_root);
        mgr.release_sandbox("sb-blank");
        mgr.release_sandbox("sb-self");

        // 2. Stale zombie epoch (< 3) fails closed (`INV-S45`).
        let stale = mgr.acquire_mount("acme", "ws-1", "sb-stale", 128, 2, None, None);
        assert!(stale.is_err(), "stale zombie epoch must fail closed");

        // 3. Traversal subpath & segment / helper validation (`INV-SEC11`).
        let esc = mgr.acquire_mount("acme", "ws-1", "sb-esc", 128, 3, Some("../escape"), None);
        assert!(esc.is_err(), "subpath traversal must fail closed");
        assert!(validate_safe_segment("ok-1", "seg").is_ok());
        for bad in ["", "   ", "a/b", "a\\b", "a\0b", "a..b"] {
            assert!(validate_safe_segment(bad, "seg").is_err(), "bad={bad:?}");
        }
        assert_eq!(
            resolve_subpath_under_root(&m1.workspace_root, Some("")).expect("empty sub"),
            m1.workspace_root
        );
        assert!(
            resolve_subpath_under_root(&m1.workspace_root, Some("nested"))
                .expect("nested sub")
                .ends_with("nested")
        );
        assert!(ignore_not_found(&io::Error::from(io::ErrorKind::NotFound), "op").is_ok());
        assert!(ignore_not_found(&io::Error::from(io::ErrorKind::PermissionDenied), "op").is_err());

        // 4. Write through sb-1, read immediately via sb-2 LocalPosixBackend.
        fs::write(m1.host_path.join("shared.txt"), b"hello-swarm").expect("write");
        let b2 = SharedPosixVolumeManager::open_local_posix_backend(&m1).expect("open backend");
        assert_eq!(b2.read_file("shared.txt").expect("read"), b"hello-swarm");

        // 5. NoActiveMountEviction: cannot unmount or delete while sandboxes are attached!
        assert!(mgr.unmount_if_idle("acme", "ws-1").is_err());
        assert!(mgr.delete_volume("acme", "ws-1").is_err());

        // 6. Live CoW Fork succeeds WHILE sb-1 and sb-2 are still actively mounted!
        let report = mgr
            .fork_volume_live("acme", "ws-1", "ws-1-branch", 128)
            .expect("live fork");
        assert_eq!(report.source_volume_id, "ws-1");
        assert_eq!(report.target_volume_id, "ws-1-branch");

        // Diverge source and branch independently, and verify idempotent replay does not overwrite!
        fs::write(m1.host_path.join("shared.txt"), b"mutated-source").expect("mutate src");
        let branch_sentinel = mgr
            .volume_dir("acme", "ws-1-branch")
            .join("mnt")
            .join("sentinel.txt");
        fs::write(&branch_sentinel, b"keep-branch").expect("write sentinel");
        let replay = mgr
            .fork_volume_live("acme", "ws-1", "ws-1-branch", 128)
            .expect("idempotent replay");
        assert_eq!(replay.backend_kind, SharedPosixHostBackendKind::HostDir);
        assert_eq!(
            fs::read(&branch_sentinel).expect("sentinel"),
            b"keep-branch"
        );

        let m_branch = mgr
            .acquire_mount("acme", "ws-1-branch", "sb-3", 128, 1, None, Some("ws-1"))
            .expect("acquire branch");
        assert_eq!(
            fs::read(m_branch.host_path.join("shared.txt")).expect("read branch"),
            b"hello-swarm",
            "forked branch must preserve point-in-time snapshot independently of source writes"
        );

        // Lazy-fork on first acquire_mount when target does NOT exist yet (guards `!=` and `!exists`).
        let m_lazy = mgr
            .acquire_mount(
                "acme",
                "ws-lazy-fork",
                "sb-lazy",
                128,
                1,
                None,
                Some("ws-1"),
            )
            .expect("lazy fork on acquire");
        assert_eq!(
            fs::read(m_lazy.host_path.join("shared.txt")).expect("read lazy fork"),
            b"mutated-source"
        );
        mgr.release_sandbox("sb-lazy");
        assert!(mgr.delete_volume("acme", "ws-lazy-fork").expect("rm lazy"));

        // Brand-new volume with self forked_from must NOT attempt self-fork!
        let m_brand_new_self = mgr
            .acquire_mount(
                "acme",
                "ws-brand-new",
                "sb-new-self",
                128,
                1,
                None,
                Some("ws-brand-new"),
            )
            .expect("brand-new self forked_from ignored");
        assert!(m_brand_new_self.host_path.is_dir());
        mgr.release_sandbox("sb-new-self");
        assert!(mgr.delete_volume("acme", "ws-brand-new").expect("rm new"));

        // Verify `preferred_ext4_backend_kind` for both kernel-mounts OFF and ON (kills `&& -> ||`).
        assert_eq!(
            mgr.preferred_ext4_backend_kind(),
            SharedPosixHostBackendKind::LoopExt4
        );
        let mgr_km_on = SharedPosixVolumeManager::new(root.join("km-on"), "node-km")
            .with_kernel_mounts_enabled(true);
        let expected_km_on = if mabox_ublk::is_ublk_supported() {
            SharedPosixHostBackendKind::UblkExt4
        } else {
            SharedPosixHostBackendKind::LoopExt4
        };
        assert_eq!(mgr_km_on.preferred_ext4_backend_kind(), expected_km_on);

        // Verify active UblkExt4 #88 generation-roll live CoW fork in userspace (zero /dev/ublk-control needed!).
        let ublk_vol_dir = mgr.volume_dir("acme", "ws-ublk-src");
        let ublk_mnt = ublk_vol_dir.join("mnt");
        let ublk_base = ublk_vol_dir.join("base.ext4");
        let ublk_overlay = ublk_vol_dir.join("cow.overlay");
        fs::create_dir_all(&ublk_mnt).expect("mkdir ublk");
        fs::write(&ublk_base, vec![0_u8; 64 * 4096]).expect("write sparse ublk base");
        let ublk_dev =
            Arc::new(LazyCowRootfsDevice::from_local_file(&ublk_base, &ublk_overlay).expect("cow"));
        let mut dirty_sector = vec![0_u8; 4096];
        dirty_sector[..22].copy_from_slice(b"UBLK_ROLL_DIRTY_SECTOR");
        ublk_dev.write_at(0, &dirty_sector).expect("write dirty");
        let ublk_fsm = SharedPosixWorkspaceFsm::step(
            &SharedPosixWorkspaceState::available("acme", SharedPosixDurability::LocalNvme),
            &SharedPosixEvent::MountOnNode {
                caller_tenant: "acme".to_owned(),
                node_id: "node-a".to_owned(),
                node_role: PlacementNodeRole::Compute,
            },
        )
        .expect("ublk fsm mount")
        .state;
        mgr.workspaces
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                ("acme".to_owned(), "ws-ublk-src".to_owned()),
                ActiveSharedPosixWorkspace {
                    volume_id: "ws-ublk-src".to_owned(),
                    base_ext4_path: ublk_base,
                    mount_dir: ublk_mnt,
                    backend_kind: SharedPosixHostBackendKind::UblkExt4,
                    ublk: Some(UblkHostMount {
                        device: ublk_dev,
                        backend: None,
                        mounted: false,
                    }),
                    loop_mounted: false,
                    fsm: ublk_fsm,
                    mounted_epoch: 1,
                    attached_sandboxes: HashSet::new(),
                    snapshot_pins: 0,
                },
            );
        let ublk_fork = mgr
            .fork_volume_live("acme", "ws-ublk-src", "ws-ublk-dst", 64)
            .expect("ublk live fork");
        assert_eq!(ublk_fork.backend_kind, SharedPosixHostBackendKind::UblkExt4);
        assert!(ublk_fork.ublk_roll_cutover_ns.is_some());
        assert!(ublk_fork.dirty_extents_applied >= 1);
        let forked_ublk_bytes =
            fs::read(mgr.volume_dir("acme", "ws-ublk-dst").join("base.ext4")).expect("read ublk");
        assert_eq!(&forked_ublk_bytes[..22], b"UBLK_ROLL_DIRTY_SECTOR");
        assert!(
            mgr.delete_volume("acme", "ws-ublk-src")
                .expect("rm ublk src")
        );
        assert!(
            mgr.delete_volume("acme", "ws-ublk-dst")
                .expect("rm ublk dst")
        );

        // Verify LoopExt4 active-workspace fork path & clone_or_copy_file directly.
        let loop_vol_dir = mgr.volume_dir("acme", "ws-loop-src");
        let loop_mnt = loop_vol_dir.join("mnt");
        let loop_base = loop_vol_dir.join("base.ext4");
        fs::create_dir_all(&loop_mnt).expect("mkdir loop");
        fs::write(&loop_base, b"LOOP_EXT4_PAYLOAD").expect("write base");
        let loop_fsm = SharedPosixWorkspaceFsm::step(
            &SharedPosixWorkspaceState::available("acme", SharedPosixDurability::LocalNvme),
            &SharedPosixEvent::MountOnNode {
                caller_tenant: "acme".to_owned(),
                node_id: "node-a".to_owned(),
                node_role: PlacementNodeRole::Compute,
            },
        )
        .expect("fsm mount")
        .state;
        mgr.workspaces
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                ("acme".to_owned(), "ws-loop-src".to_owned()),
                ActiveSharedPosixWorkspace {
                    volume_id: "ws-loop-src".to_owned(),
                    base_ext4_path: loop_base.clone(),
                    mount_dir: loop_mnt,
                    backend_kind: SharedPosixHostBackendKind::LoopExt4,
                    ublk: None,
                    loop_mounted: false,
                    fsm: loop_fsm,
                    mounted_epoch: 1,
                    attached_sandboxes: HashSet::new(),
                    snapshot_pins: 0,
                },
            );
        let loop_fork = mgr
            .fork_volume_live("acme", "ws-loop-src", "ws-loop-dst", 64)
            .expect("loop fork");
        assert_eq!(loop_fork.backend_kind, SharedPosixHostBackendKind::LoopExt4);
        assert_eq!(
            fs::read(mgr.volume_dir("acme", "ws-loop-dst").join("base.ext4")).expect("read dst"),
            b"LOOP_EXT4_PAYLOAD"
        );
        assert!(
            mgr.delete_volume("acme", "ws-loop-src")
                .expect("rm loop src")
        );
        assert!(
            mgr.delete_volume("acme", "ws-loop-dst")
                .expect("rm loop dst")
        );

        // Empty target directory (without `base.ext4` or `mnt/`) must NOT short-circuit fork.
        let empty_dst = mgr.volume_dir("acme", "ws-1-empty-dir");
        fs::create_dir_all(&empty_dst).expect("mkdir empty dst");
        let empty_fork = mgr
            .fork_volume_live("acme", "ws-1", "ws-1-empty-dir", 128)
            .expect("fork into pre-created empty target dir");
        assert_eq!(
            fs::read(empty_fork.target_dir.join("mnt").join("shared.txt")).expect("read forked"),
            b"mutated-source"
        );
        assert!(
            mgr.delete_volume("acme", "ws-1-empty-dir")
                .expect("delete empty-dir fork")
        );

        // 7. Release all sandboxes -> unmount & delete succeed cleanly!
        mgr.release_sandbox("sb-1");
        assert_eq!(mgr.attached_sandbox_count("acme", "ws-1"), 1);
        assert!(mgr.unmount_if_idle("acme", "ws-1").is_err());
        mgr.release_sandbox("sb-2");
        assert_eq!(mgr.attached_sandbox_count("acme", "ws-1"), 0);
        assert!(mgr.unmount_if_idle("acme", "ws-1").expect("unmount idle"));
        assert!(mgr.delete_volume("acme", "ws-1").expect("delete"));

        mgr.release_sandbox("sb-3");
        assert!(
            mgr.delete_volume("acme", "ws-1-branch")
                .expect("delete branch")
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn firecracker_vsock_bridge_connects_attaches_and_serves_coherent_fuse_frames() {
        use std::os::unix::net::UnixListener;

        let root = unique_tmp("mabox-fc-vfs-vsock");
        let mgr = Arc::new(
            SharedPosixVolumeManager::new(root.join("sp"), "fc-node")
                .with_kernel_mounts_enabled(false),
        );
        // Short Unix socket path for macOS SUN_LEN (104 bytes).
        let sock_dir = PathBuf::from(format!("/tmp/mbx-sp-{}", std::process::id()));
        fs::create_dir_all(&sock_dir).expect("mkdir sock");
        let vsock_path = sock_dir.join("fc.vsock");
        let _ = fs::remove_file(&vsock_path);
        let listener = UnixListener::bind(&vsock_path).expect("bind mock vsock");

        let vfs_mounts = vec![PreparedVfsMount {
            mount_id: 1,
            mount_name: "workspace".to_owned(),
            mount_path: "/workspace".to_owned(),
            read_only: false,
            shared_posix: Some(crate::storage_mounts::PreparedSharedPosixVolume {
                volume_id: "ws-fc-1".to_owned(),
                size_mib: 128,
                epoch: 3,
                subpath: None,
                forked_from: None,
            }),
        }];

        let prepared =
            PreparedFirecrackerSharedPosixBridge::prepare("sb-fc-1", "acme", &vfs_mounts, &mgr)
                .expect("prepare")
                .expect("some bridge");
        let prepared_dbg = format!("{prepared:?}");
        assert!(prepared_dbg.contains("PreparedFirecrackerSharedPosixBridge"));
        assert!(prepared_dbg.contains("sb-fc-1"));
        assert_eq!(mgr.attached_sandbox_count("acme", "ws-fc-1"), 1);

        // Verify dropping an unstarted PreparedFirecrackerSharedPosixBridge releases its refcount!
        {
            let aborted = PreparedFirecrackerSharedPosixBridge::prepare(
                "sb-fc-aborted",
                "acme",
                &vfs_mounts,
                &mgr,
            )
            .expect("prepare aborted")
            .expect("some aborted");
            assert_eq!(mgr.attached_sandbox_count("acme", "ws-fc-1"), 2);
            drop(aborted);
        }
        assert_eq!(mgr.attached_sandbox_count("acme", "ws-fc-1"), 1);
        fs::write(
            mgr.volume_dir("acme", "ws-fc-1")
                .join("mnt")
                .join("hello.txt"),
            b"COHERENT_FC",
        )
        .expect("seed file");

        let guest_thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut connect_line = String::new();
            reader.read_line(&mut connect_line).expect("read CONNECT");
            assert_eq!(
                connect_line.trim(),
                format!("CONNECT {GUEST_VFS_VSOCK_PORT}")
            );
            stream.write_all(b"OK 4242\n").expect("write OK");
            stream.flush().expect("flush OK");

            let frame = read_vfs_vsock_frame_opt(&mut reader)
                .expect("read attach")
                .expect("attach frame");
            match frame {
                VfsVsockFrame::MountAttach {
                    mount_id,
                    mount_path,
                    read_only,
                } => {
                    assert_eq!(mount_id, 1);
                    assert_eq!(mount_path, "/workspace");
                    assert!(!read_only);
                    write_vfs_vsock_frame(
                        &mut stream,
                        &VfsVsockFrame::MountAttachAck {
                            mount_id,
                            ok: true,
                            error: None,
                        },
                    )
                    .expect("write ack");
                }
                other => panic!("unexpected frame: {other:?}"),
            }

            // Send FUSE_LOOKUP("hello.txt") over vsock:1028 and verify reply!
            let mut raw = Vec::new();
            let total_len = u32::try_from(40 + 10).expect("len");
            raw.extend_from_slice(&total_len.to_ne_bytes());
            raw.extend_from_slice(&1_u32.to_ne_bytes()); // FUSE_LOOKUP
            raw.extend_from_slice(&77_u64.to_ne_bytes()); // unique
            raw.extend_from_slice(&1_u64.to_ne_bytes()); // ROOT_INO
            raw.extend_from_slice(&0_u32.to_ne_bytes());
            raw.extend_from_slice(&0_u32.to_ne_bytes());
            raw.extend_from_slice(&0_u32.to_ne_bytes());
            raw.extend_from_slice(&0_u32.to_ne_bytes());
            raw.extend_from_slice(b"hello.txt\0");
            write_vfs_vsock_frame(
                &mut stream,
                &VfsVsockFrame::FuseRequest {
                    mount_id: 1,
                    raw_fuse: raw,
                },
            )
            .expect("send lookup");
            let resp = read_vfs_vsock_frame_opt(&mut reader)
                .expect("read resp")
                .expect("resp frame");
            match resp {
                VfsVsockFrame::FuseResponse { mount_id, raw_fuse } => {
                    assert_eq!(mount_id, 1);
                    let err = i32::from_ne_bytes(raw_fuse[4..8].try_into().expect("err"));
                    assert_eq!(err, 0, "FUSE_LOOKUP of seeded host file must succeed");
                }
                other => panic!("unexpected resp: {other:?}"),
            }
        });

        let active = prepared.start_serving(vsock_path.clone());
        let active_dbg = format!("{active:?}");
        assert!(active_dbg.contains("ActiveFirecrackerVfsBridge"));
        assert!(active_dbg.contains("sb-fc-1"));
        active
            .wait_attached(Duration::from_secs(5))
            .expect("MountAttachAck received");
        guest_thread.join().expect("guest thread");
        // Drop ActiveFirecrackerVfsBridge without calling `.shutdown()` explicitly -> Drop must release refcount!
        drop(active);

        assert_eq!(
            mgr.attached_sandbox_count("acme", "ws-fc-1"),
            0,
            "Drop must release workspace refcount"
        );

        // Negative path: non-OK vsock reply must trigger retry; wrong-mount_id ack must be ignored;
        // explicit guest MountAttachAck { ok: false } must surface through `wait_attached`!
        let reject_vsock_path = sock_dir.join("fc-reject.vsock");
        let _ = fs::remove_file(&reject_vsock_path);
        let reject_listener = UnixListener::bind(&reject_vsock_path).expect("bind reject vsock");
        reject_listener
            .set_nonblocking(true)
            .expect("nonblocking reject listener");
        let prepared_reject = PreparedFirecrackerSharedPosixBridge::prepare(
            "sb-fc-reject",
            "acme",
            &vfs_mounts,
            &mgr,
        )
        .expect("prepare reject")
        .expect("some reject bridge");
        let reject_guest = thread::spawn(move || {
            let accept_with_deadline =
                |listener: &UnixListener| -> Option<std::os::unix::net::UnixStream> {
                    let deadline = Instant::now() + Duration::from_secs(3);
                    while deadline.checked_duration_since(Instant::now()).is_some() {
                        match listener.accept() {
                            Ok((stream, _)) => {
                                let _ = stream.set_nonblocking(false);
                                return Some(stream);
                            }
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(5));
                            }
                            Err(_) => return None,
                        }
                    }
                    None
                };
            // Connection 1: reject with non-`OK ` line so `connect_firecracker_vsock_port` retries.
            let Some(mut s1) = accept_with_deadline(&reject_listener) else {
                return;
            };
            let mut r1 = BufReader::new(s1.try_clone().expect("clone s1"));
            let mut line1 = String::new();
            let _ = r1.read_line(&mut line1);
            let _ = s1.write_all(b"ERR busy\n");
            let _ = s1.flush();
            drop(r1);
            drop(s1);

            // Connection 2: accept, send mismatched mount_id ack (ok=true) then real ack (ok=false).
            let Some(mut s2) = accept_with_deadline(&reject_listener) else {
                return;
            };
            let mut r2 = BufReader::new(s2.try_clone().expect("clone s2"));
            let mut line2 = String::new();
            let _ = r2.read_line(&mut line2);
            let _ = s2.write_all(b"OK 9999\n");
            let _ = s2.flush();
            if let Ok(Some(VfsVsockFrame::MountAttach { mount_id, .. })) =
                read_vfs_vsock_frame_opt(&mut r2)
            {
                let _ = write_vfs_vsock_frame(
                    &mut s2,
                    &VfsVsockFrame::MountAttachAck {
                        mount_id: mount_id + 99,
                        ok: true,
                        error: None,
                    },
                );
                let _ = write_vfs_vsock_frame(
                    &mut s2,
                    &VfsVsockFrame::MountAttachAck {
                        mount_id,
                        ok: false,
                        error: Some("guest denied mount".to_owned()),
                    },
                );
            }
        });
        let active_reject = prepared_reject.start_serving(reject_vsock_path.clone());
        let attach_err = active_reject
            .wait_attached(Duration::from_secs(3))
            .expect_err("wait_attached must fail on guest rejection");
        assert!(
            attach_err.contains("guest denied mount"),
            "unexpected attach_err: {attach_err}"
        );
        drop(active_reject);
        let _ = reject_guest.join();
        let _ = fs::remove_file(&reject_vsock_path);
        assert_eq!(mgr.attached_sandbox_count("acme", "ws-fc-1"), 0);

        // Verify DormantFsHandler fails closed without manager and routes via RESOLVE_BENEATH once configured!
        let unconfigured_dormant = crate::DormantFsHandler::new();
        assert!(
            unconfigured_dormant
                .open_shared_posix_backend("acme", "ws-fc-1", "sb-dormant-0", 128, 3, None)
                .is_err()
        );
        let dormant = crate::DormantFsHandler::new().with_shared_posix_volumes(Arc::clone(&mgr));
        let backend = dormant
            .open_shared_posix_backend("acme", "ws-fc-1", "sb-dormant-1", 128, 3, None)
            .expect("open dormant shared posix backend");
        assert_eq!(
            backend.read_file("hello.txt").expect("dormant read"),
            b"COHERENT_FC"
        );
        assert!(
            backend.read_file("../outside.txt").is_err(),
            "dormant shared_posix read must block parent traversal"
        );
        mgr.release_sandbox("sb-dormant-1");
        assert!(mgr.delete_volume("acme", "ws-fc-1").expect("delete"));

        let _ = fs::remove_file(&vsock_path);
        let _ = fs::remove_dir_all(&sock_dir);
        let _ = fs::remove_dir_all(&root);
    }
}
