//! Native Firecracker cloud mounts, built-in vault secret images, and
//! per-sandbox `ext4` disk expansion.
//!
//! This module implements host-side storage preparation so cloud Firecracker
//! sandboxes support `MountKind::Memory`, `MountKind::Shadow`, built-in
//! `env://`, `file://`, `vault://`, `gcp://`, and `aws-sm://` `VaultRef`
//! secrets, and configurable `disk_size_mib` rootfs expansion natively —
//! without requiring external `MABOX_MOUNT_HOOK` or `MABOX_VAULT_HOOK` scripts.
//!
//! External hooks remain strictly required (fail-closed) only for:
//! - `MountKind::HostPath` in cloud Firecracker (`MABOX_MOUNT_HOOK`)
//! - Custom internal KMS URI schemes or unconfigured external providers
//!   not satisfied via `secret_overrides` (`MABOX_VAULT_HOOK`).

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use mabox_control::{
    MIN_DISK_SIZE_MIB, MountKind, MountWriteMode, SandboxPolicy, VaultRef, VolumeDriverKind,
    validate_disk_size_mib,
};
use mabox_core::fsm::vfs::pmem_slab::{
    DEFAULT_PMEM_SLAB_SLOT_BYTES, DEFAULT_PMEM_SLAB_SLOT_COUNT, PMEM_ALIGNMENT_BYTES,
    align_up_pmem_2mib,
};
use mabox_oci::{Ext4PackOptions, find_mke2fs_bin, pack_ext4_rootfs};
use mabox_storage::{Digest, LayerStore, clone_file_cow};

use crate::secret_resolver::{SecretBytes, SecretResolver};

const MIB: u64 = 1024 * 1024;
const VAULT_MOUNT_DIR: &str = "/run/mabox-vaults";
/// Minimum volume size (in MiB) eligible for automatic `XFS` v5 formatting
/// (`mkfs.xfs` rejects filesystems smaller than 300 MiB).
const XFS_MIN_VOLUME_SIZE_MIB: u64 = 300;
const XFS_KERNEL_SYMBOL: &[u8] = b"xfs_fs_type";

/// Result of expanding a writable sandbox rootfs `ext4` image to a requested
/// `disk_size_mib`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiskExpandReport {
    pub previous_bytes: u64,
    pub final_bytes: u64,
    /// `true` when host `resize2fs` expanded the ext4 superblock offline.
    pub resized_offline: bool,
    /// `true` when the backing file was grown sparsely and the guest PID 1
    /// should run online `resize2fs /dev/vda` via `mabox.grow_root=1`.
    pub needs_online_grow: bool,
}

/// Guest-side mount mode for an attached secondary `virtio-blk` drive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlkGuestMountMode {
    ReadOnly,
    ReadWrite,
    /// Persistent `RPO=0` volume mount (`rwsync`): full ext4 write barriers /
    /// journal commits (no `barrier=0,commit=60`) so `fsync()` is crash-safe.
    PersistentReadWrite,
    /// Read-only lower `ext4` block device wrapped in a guest `tmpfs` overlayfs.
    Ephemeral,
}

impl BlkGuestMountMode {
    #[must_use]
    pub const fn as_boot_arg(self) -> &'static str {
        match self {
            Self::ReadOnly => "ro",
            Self::ReadWrite => "rw",
            Self::PersistentReadWrite => "rwsync",
            Self::Ephemeral => "ephemeral",
        }
    }
}

/// Declarative mount instruction serialized into kernel `boot_args` for
/// `mabox-guest-agent` PID 1 bootstrap.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GuestMountDirective {
    Tmpfs {
        mount_path: String,
        read_only: bool,
    },
    Blk {
        device: String,
        mount_path: String,
        mode: BlkGuestMountMode,
    },
    VaultBind {
        source_path: String,
        target_path: String,
    },
    /// Read-only single-file bind mount (`mabox.bind=src:dst`), executed in PID 1
    /// via two-step `MS_BIND` + `MS_BIND | MS_REMOUNT | MS_RDONLY` (ADR-020).
    BindReadOnly {
        source_path: String,
        target_path: String,
    },
    /// Read-only or ephemeral-lowerdir `virtio-pmem` DAX device
    /// (`mabox.mount=pmem:<dev>:<path>:<ro|ephemeral>`).
    Pmem {
        device: String,
        mount_path: String,
        ephemeral: bool,
    },
    /// Host-managed VFS (`ObjectStore`, `OciImage`, `VirtualFs`) attached via
    /// `FUSE-over-vsock` (`GUEST_VFS_VSOCK_PORT = 1028`, ADR-015 Phase 2).
    Vfs {
        mount_id: u32,
        mount_path: String,
        read_only: bool,
    },
}

/// Secondary read-only `virtio-pmem` device prepared under `<sandbox_dir>/mounts/...`.
///
/// Backing files are always 2 MiB-aligned (`PMEM_ALIGNMENT_BYTES`) and
/// `relative_path` is sandbox-relative so Firecracker snapshots remain portable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedPmemDevice {
    pub id: String,
    pub relative_path: String,
    pub host_path: PathBuf,
    pub read_only: bool,
}

/// Per-TrustDomain `virtio-pmem` Chunk Slab attached for Route B zero-copy
/// `mabox-vfs` reads over `FUSE-over-vsock:1028` (`INV-S26`, `INV-SEC9`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedVfsPmemSlab {
    pub device_id: String,
    pub guest_device: String,
    pub relative_path: String,
    pub host_path: PathBuf,
    pub owner_trust_domain: String,
    pub slot_size_bytes: u32,
    pub slot_count: u32,
}

/// Secondary `virtio-blk` drive prepared under `<sandbox_dir>/mounts/...`.
///
/// `relative_path` is always sandbox-relative so Firecracker snapshot `vmstate`
/// remains portable across clones and restores.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedDrive {
    pub drive_id: String,
    pub relative_path: String,
    pub host_path: PathBuf,
    pub is_read_only: bool,
    /// `true` when this drive is a disposable sandbox-private `CoW`/ephemeral
    /// clone that is never synced back to durable storage (safe for
    /// `cache_type = "Unsafe"` on CI profiles). Non-ephemeral `ReadWrite`
    /// drives always have `is_ephemeral = false`.
    pub is_ephemeral: bool,
    /// `true` when this drive backs a first-class persistent `/v1/volumes`
    /// `MountKind::Volume` disk (strictly `Writeback` + `Sync` engine so
    /// guest `REQ_OP_FLUSH` barriers are honored without `io_uring` `io-wq`
    /// latency penalties).
    pub is_persistent_volume: bool,
}

/// Co-located `SharedPosix` workspace metadata attached to a [`PreparedVfsMount`]
/// served over Firecracker `FUSE-over-vsock:1028` (`#144`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedSharedPosixVolume {
    pub volume_id: String,
    pub size_mib: u64,
    pub epoch: u64,
    pub subpath: Option<String>,
    pub forked_from: Option<String>,
}

/// One host-managed VFS mount prepared for Firecracker `FUSE-over-vsock` (`port 1028`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedVfsMount {
    pub mount_id: u32,
    pub mount_name: String,
    pub mount_path: String,
    pub read_only: bool,
    /// Present when this VFS mount is backed by a single-host co-located
    /// `SharedPosix` workspace (`#144`) via [`mabox_vfs::LocalPosixBackend`].
    pub shared_posix: Option<PreparedSharedPosixVolume>,
}

/// Output of [`prepare_firecracker_mounts`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PreparedFirecrackerMounts {
    pub drives: Vec<PreparedDrive>,
    /// Secondary read-only `virtio-pmem` devices attached via `PUT /pmem/{id}`
    /// (Route A immutable DAX volumes + optional Route B VFS Chunk Slab).
    pub pmem_devices: Vec<PreparedPmemDevice>,
    /// Optional Route B per-TrustDomain `virtio-pmem` Chunk Slab for zero-copy
    /// `mabox-vfs` reads over `FUSE-over-vsock:1028`.
    pub vfs_pmem_slab: Option<PreparedVfsPmemSlab>,
    pub directives: Vec<GuestMountDirective>,
    /// Host-managed VFS mounts served over `GUEST_VFS_VSOCK_PORT` (`1028`).
    pub vfs_mounts: Vec<PreparedVfsMount>,
    /// `true` when at least one mount uses `MountKind::HostPath`.
    pub needs_external_mount_hook: bool,
    /// `true` when at least one `VaultRef` uses a custom or unconfigured
    /// external URI scheme not resolved natively or via `secret_overrides`.
    pub needs_external_vault_hook: bool,
}

/// Optional overrides for volume image formatting, persistent volume
/// directory resolution, and auto-probed Firecracker fast paths.
#[derive(Clone, Debug, Default)]
pub struct PrepareMountsOptions {
    pub mke2fs_bin: Option<PathBuf>,
    pub mkfs_xfs_bin: Option<PathBuf>,
    pub volumes_root: Option<PathBuf>,
    /// `true` when the target Firecracker guest kernel supports mounting `XFS`
    /// (`CONFIG_XFS_FS=y`, auto-probed via [`kernel_image_supports_xfs`]).
    pub kernel_supports_xfs: bool,
    /// Auto-probed by `FirecrackerRuntime` when the Firecracker VMM supports
    /// `PUT /pmem/{id}` (`>= v1.12`). Promotes immutable read-only/ephemeral
    /// shadow & harness volumes to `virtio-pmem` DAX (Route A) and attaches a
    /// per-TrustDomain `virtio-pmem` VFS Chunk Slab when `vfs_mounts` are
    /// present (Route B).
    pub enable_pmem_dax: bool,
    /// Optional host directory on the same filesystem as `sandbox_dir` used to
    /// cache immutable 2 MiB-aligned read-only `virtio-pmem` images sharded per
    /// trust domain (`INV-SEC9`). When set, sandboxes in the same trust domain
    /// `hard_link` to the exact same host `inode` so Linux shares a single
    /// host page cache (`inode->i_mapping`) across N concurrent microVMs.
    pub shared_pmem_cache_dir: Option<PathBuf>,
}

/// Probes an uncompressed Linux `vmlinux` image once (process-cached) for
/// built-in `XFS` filesystem support (`xfs_fs_type` symbol) so persistent
/// volumes can auto-promote to `XFS` (`AGENTS.md` §1) while failing safe to
/// `ext4` on minimal custom kernels lacking `CONFIG_XFS_FS`.
#[must_use]
pub fn kernel_image_supports_xfs(kernel_path: &Path) -> bool {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, bool>>> = OnceLock::new();
    let key = fs::canonicalize(kernel_path).unwrap_or_else(|_| kernel_path.to_path_buf());
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(&cached) = guard.get(&key)
    {
        return cached;
    }
    let supported = scan_file_for_bytes(&key, XFS_KERNEL_SYMBOL);
    if let Ok(mut guard) = cache.lock() {
        guard.insert(key, supported);
    }
    supported
}

fn scan_file_for_bytes(path: &Path, needle: &[u8]) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let overlap = needle.len().saturating_sub(1);
    let mut buf = vec![0_u8; 256 * 1024 + overlap];
    let mut carry = 0_usize;
    loop {
        let Ok(read) = file.read(&mut buf[carry..]) else {
            return false;
        };
        if read == 0 {
            return false;
        }
        let valid = carry + read;
        if buf[..valid]
            .windows(needle.len())
            .any(|window| window == needle)
        {
            return true;
        }
        if valid >= overlap && overlap > 0 {
            buf.copy_within((valid - overlap)..valid, 0);
            carry = overlap;
        } else {
            carry = valid;
        }
    }
}

fn find_mkfs_xfs_bin() -> Option<PathBuf> {
    if let Some(raw) = env::var_os("MABOX_MKFS_XFS_BIN").filter(|v| !v.is_empty()) {
        let candidate = PathBuf::from(raw);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("mkfs.xfs");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    for fixed in [
        "/sbin/mkfs.xfs",
        "/usr/sbin/mkfs.xfs",
        "/bin/mkfs.xfs",
        "/usr/bin/mkfs.xfs",
    ] {
        let candidate = PathBuf::from(fixed);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn resolve_volumes_root(storage: &LayerStore, options: &PrepareMountsOptions) -> PathBuf {
    if let Some(root) = &options.volumes_root {
        return root.clone();
    }
    if let Some(raw) = env::var_os("MABOX_VOLUMES_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(raw);
    }
    storage.root().join("volumes")
}

pub(crate) fn sanitize_volume_path_segment(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.starts_with('.')
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "invalid persistent volume {label} {raw:?}: only [A-Za-z0-9._-] without leading dot or '..' is allowed"
        ));
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn resolve_persistent_volume_backing_path(
    volumes_root: &Path,
    safe_tenant: &str,
    safe_volume_id: &str,
) -> PathBuf {
    let tenant_dir = volumes_root.join(safe_tenant);
    let legacy_ext4 = tenant_dir.join(format!("{safe_volume_id}.ext4"));
    if legacy_ext4.exists() {
        return legacy_ext4;
    }
    tenant_dir.join(format!("{safe_volume_id}.img"))
}

fn try_format_volume_xfs(
    mkfs_xfs: &Path,
    tmp_path: &Path,
    effective_mib: u64,
    kernel_supports_xfs: bool,
) -> bool {
    if !kernel_supports_xfs || effective_mib < XFS_MIN_VOLUME_SIZE_MIB {
        return false;
    }
    // `-K` skips discard on sparse backing files; XFS v5 uses CRC32C-checksummed
    // single-barrier CIL commits (strict RPO=0 crash consistency) and strictly
    // dominates ext4 JBD2 under `Writeback` barriers on both sequential writes
    // and synchronous small-file ops.
    Command::new(mkfs_xfs)
        .args(["-f", "-q", "-K", "-L", "mabox-vol"])
        .arg(tmp_path)
        .output()
        .is_ok_and(|out| out.status.success())
}

#[allow(clippy::too_many_lines)]
fn ensure_persistent_volume_image(
    path: &Path,
    size_mib: u64,
    options: &PrepareMountsOptions,
) -> Result<(), String> {
    if path.exists() {
        return Ok(());
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("volume path {} has no parent directory", path.display()))?;
    fs::create_dir_all(parent).map_err(|err| {
        format!(
            "failed to create persistent volume dir {}: {err}",
            parent.display()
        )
    })?;
    let effective_mib = size_mib.max(u64::from(MIN_DISK_SIZE_MIB));
    let target_bytes = effective_mib
        .checked_mul(MIB)
        .ok_or_else(|| format!("persistent volume size_mib {effective_mib} overflowed u64"))?;

    let mkfs_xfs = options.mkfs_xfs_bin.clone().or_else(find_mkfs_xfs_bin);
    let wants_xfs = options.kernel_supports_xfs
        && effective_mib >= XFS_MIN_VOLUME_SIZE_MIB
        && mkfs_xfs.is_some();
    let mke2fs = options.mke2fs_bin.clone().or_else(find_mke2fs_bin);
    if !wants_xfs && mke2fs.is_none() {
        return Err(
            "mke2fs not found on host; install e2fsprogs (or xfsprogs) or set MABOX_MKE2FS_BIN to format persistent volumes"
                .to_owned(),
        );
    }

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("volume.img");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{stamp}", std::process::id()));
    let file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&tmp_path)
        .map_err(|err| {
            format!(
                "failed to create staging volume image {}: {err}",
                tmp_path.display()
            )
        })?;
    if let Err(err) = file.set_len(target_bytes) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to allocate sparse volume image {} ({effective_mib} MiB): {err}",
            tmp_path.display()
        ));
    }
    drop(file);

    let formatted_xfs = mkfs_xfs.as_deref().is_some_and(|bin| {
        try_format_volume_xfs(bin, &tmp_path, effective_mib, options.kernel_supports_xfs)
    });
    if !formatted_xfs {
        let Some(mke2fs_bin) = mke2fs else {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "mkfs.xfs failed formatting persistent volume {} and mke2fs fallback is unavailable",
                path.display()
            ));
        };
        let output = Command::new(&mke2fs_bin)
            .args([
                "-t",
                "ext4",
                "-b",
                "4096",
                "-F",
                "-q",
                "-E",
                "lazy_itable_init=0,lazy_journal_init=0",
                "-L",
                "mabox-vol",
            ])
            .arg(&tmp_path)
            .output()
            .map_err(|err| {
                let _ = fs::remove_file(&tmp_path);
                format!(
                    "failed to invoke mke2fs ({}) for persistent volume {}: {err}",
                    mke2fs_bin.display(),
                    path.display()
                )
            })?;
        if !output.status.success() {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "mke2fs failed formatting persistent volume {} ({:?}): {}",
                path.display(),
                output.status.code(),
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
    }

    // Publish atomically without clobbering an image raced into existence by another process.
    publish_staged_volume_image(&tmp_path, path)
}

fn publish_staged_volume_image(tmp_path: &Path, path: &Path) -> Result<(), String> {
    match fs::hard_link(tmp_path, path) {
        Ok(()) => {
            let _ = fs::remove_file(tmp_path);
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(tmp_path);
            Ok(())
        }
        Err(_) => {
            if path.exists() {
                let _ = fs::remove_file(tmp_path);
                Ok(())
            } else {
                fs::rename(tmp_path, path).map_err(|err| {
                    let _ = fs::remove_file(tmp_path);
                    format!(
                        "failed to publish formatted persistent volume {}: {err}",
                        path.display()
                    )
                })
            }
        }
    }
}

fn allocate_sparse_volume_if_mke2fs_missing(
    path: &Path,
    size_mib: u64,
    format_result: Result<(), String>,
) -> Result<bool, String> {
    match format_result {
        Ok(()) => Ok(false),
        Err(err) if err.contains("mke2fs not found on host") => {
            let parent = path
                .parent()
                .ok_or_else(|| format!("volume path {} has no parent directory", path.display()))?;
            fs::create_dir_all(parent).map_err(|io_err| {
                format!(
                    "failed to create persistent volume dir {}: {io_err}",
                    parent.display()
                )
            })?;
            let effective_mib = size_mib.max(u64::from(MIN_DISK_SIZE_MIB));
            let target_bytes = effective_mib.checked_mul(MIB).ok_or_else(|| {
                format!("persistent volume size_mib {effective_mib} overflowed u64")
            })?;
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("volume.img");
            let tmp_path = parent.join(format!(
                ".{file_name}.sparse.{}.{stamp}",
                std::process::id()
            ));
            let file = OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&tmp_path)
                .map_err(|io_err| {
                    format!(
                        "failed to create sparse volume image {}: {io_err}",
                        tmp_path.display()
                    )
                })?;
            if let Err(io_err) = file.set_len(target_bytes) {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "failed to allocate sparse volume image {} ({effective_mib} MiB): {io_err}",
                    tmp_path.display()
                ));
            }
            drop(file);
            publish_staged_volume_image(&tmp_path, path)?;
            Ok(true)
        }
        Err(err) => Err(err),
    }
}

/// Ensures a persistent volume backing image exists at `path`.
///
/// Formats the image on the host with `mke2fs`/`mkfs.xfs` when available.
/// When host formatting tools are absent (common on macOS laptops without
/// Homebrew `e2fsprogs`), allocates an empty sparse image of `size_mib` and
/// returns `Ok(true)` so the Linux microVM guest formats it with `mkfs.ext4`
/// on first mount. Returns `Ok(false)` when the image already existed or was
/// formatted on the host.
pub(crate) fn ensure_persistent_volume_image_or_sparse(
    path: &Path,
    size_mib: u64,
    options: &PrepareMountsOptions,
) -> Result<bool, String> {
    if path.exists() {
        return Ok(false);
    }
    let res = ensure_persistent_volume_image(path, size_mib, options);
    allocate_sparse_volume_if_mke2fs_missing(path, size_mib, res)
}

/// Resolves the persistent volumes root directory from an optional
/// `MABOX_VOLUMES_DIR` environment override, falling back to `fallback_dir`.
pub(crate) fn resolve_volumes_root_from_env(
    env_override: Option<&std::ffi::OsStr>,
    fallback_dir: &Path,
) -> PathBuf {
    env_override
        .filter(|v| !v.is_empty())
        .map_or_else(|| fallback_dir.to_path_buf(), PathBuf::from)
}

/// Resolves the host persistent volumes root directory from `MABOX_VOLUMES_DIR`
/// or `fallback_dir`.
pub(crate) fn resolve_volumes_root_with_fallback(fallback_dir: &Path) -> PathBuf {
    let env_val = std::env::var_os("MABOX_VOLUMES_DIR");
    resolve_volumes_root_from_env(env_val.as_deref(), fallback_dir)
}

/// Performs an O(1) copy-on-write clone (APFS `clonefile` / Linux `FICLONE`
/// with byte-copy fallback) of a persistent volume image from `src_volume_id`
/// to `dst_volume_id` within the same tenant.
pub(crate) fn clone_persistent_volume_image(
    volumes_root: &Path,
    tenant: &str,
    src_volume_id: &str,
    dst_volume_id: &str,
) -> Result<PathBuf, String> {
    let safe_tenant = sanitize_volume_path_segment(tenant, "tenant")?;
    let safe_src = sanitize_volume_path_segment(src_volume_id, "source volume_id")?;
    let safe_dst = sanitize_volume_path_segment(dst_volume_id, "target volume_id")?;
    let src_path = resolve_persistent_volume_backing_path(volumes_root, &safe_tenant, &safe_src);
    if !src_path.is_file() {
        return Err(format!(
            "source persistent volume image {} does not exist",
            src_path.display()
        ));
    }
    let dst_dir = volumes_root.join(&safe_tenant);
    fs::create_dir_all(&dst_dir).map_err(|err| {
        format!(
            "failed to create destination volume directory {}: {err}",
            dst_dir.display()
        )
    })?;
    let dst_path = dst_dir.join(format!("{safe_dst}.img"));
    let _ = mabox_storage::clone_file_cow(&src_path, &dst_path).map_err(|err| {
        format!(
            "failed to CoW-clone persistent volume {} -> {}: {err}",
            src_path.display(),
            dst_path.display()
        )
    })?;
    Ok(dst_path)
}

/// Removes a persistent volume image (`.img` and legacy `.ext4`) under `volumes_root`.
pub(crate) fn remove_persistent_volume_image_at_root(
    volumes_root: &Path,
    tenant: &str,
    volume_id: &str,
) -> Result<bool, String> {
    let safe_tenant = sanitize_volume_path_segment(tenant, "tenant")?;
    let safe_vol = sanitize_volume_path_segment(volume_id, "volume_id")?;
    let tenant_dir = volumes_root.join(&safe_tenant);
    let mut removed = false;
    for candidate in [
        tenant_dir.join(format!("{safe_vol}.img")),
        tenant_dir.join(format!("{safe_vol}.ext4")),
    ] {
        match fs::remove_file(&candidate) {
            Ok(()) => removed = true,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "failed to remove persistent volume image {}: {err}",
                    candidate.display()
                ));
            }
        }
    }
    Ok(removed)
}

fn link_persistent_volume_into_sandbox(vol_path: &Path, sandbox_link: &Path) -> Result<(), String> {
    if sandbox_link.exists() || sandbox_link.symlink_metadata().is_ok() {
        let _ = fs::remove_file(sandbox_link);
    }
    match fs::hard_link(vol_path, sandbox_link) {
        Ok(()) => Ok(()),
        Err(hard_err) => {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(vol_path, sandbox_link).map_err(|sym_err| {
                    format!(
                        "failed to link persistent volume {} into sandbox {} (hard_link: {hard_err}; symlink: {sym_err})",
                        vol_path.display(),
                        sandbox_link.display()
                    )
                })
            }
            #[cfg(not(unix))]
            {
                Err(format!(
                    "failed to hard-link persistent volume {} into sandbox {}: {hard_err}",
                    vol_path.display(),
                    sandbox_link.display()
                ))
            }
        }
    }
}

/// Removes the persistent `BlockUblk` backing image (`.img` or legacy `.ext4`)
/// for `(tenant, volume_id)` from host storage (`MABOX_VOLUMES_DIR` or
/// `<storage_root>/volumes`).
///
/// Returns `Ok(true)` if at least one backing image existed and was unlinked,
/// or `Ok(false)` if it was already absent.
///
/// # Errors
///
/// Returns an error if `tenant` or `volume_id` fails path-segment validation
/// or if unlinking fails with an OS error other than `NotFound`.
pub fn remove_persistent_volume_image(
    storage: &LayerStore,
    volumes_root: Option<&Path>,
    tenant: &str,
    volume_id: &str,
) -> Result<bool, String> {
    let safe_tenant = sanitize_volume_path_segment(tenant, "tenant")?;
    let safe_volume_id = sanitize_volume_path_segment(volume_id, "volume_id")?;
    let opts = PrepareMountsOptions {
        volumes_root: volumes_root.map(Path::to_path_buf),
        ..PrepareMountsOptions::default()
    };
    let tenant_dir = resolve_volumes_root(storage, &opts).join(&safe_tenant);
    let mut removed_any = false;
    for ext in ["img", "ext4"] {
        let vol_path = tenant_dir.join(format!("{safe_volume_id}.{ext}"));
        match fs::remove_file(&vol_path) {
            Ok(()) => removed_any = true,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "failed to remove persistent volume image {}: {err}",
                    vol_path.display()
                ));
            }
        }
    }
    Ok(removed_any)
}

/// Locates `resize2fs` on the host across `MABOX_RESIZE2FS_BIN`, standard Linux
/// sbin paths, Homebrew `e2fsprogs`, and `PATH`.
#[must_use]
pub fn find_resize2fs_bin() -> Option<PathBuf> {
    if let Some(raw) = env::var_os("MABOX_RESIZE2FS_BIN").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(p);
        }
    }
    for candidate in [
        "/sbin/resize2fs",
        "/usr/sbin/resize2fs",
        "/opt/homebrew/opt/e2fsprogs/sbin/resize2fs",
        "/usr/local/opt/e2fsprogs/sbin/resize2fs",
    ] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("resize2fs");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Sparsely expands `disk_path` to at least `target_size_mib` MiB and attempts
/// an offline `resize2fs -f`.
///
/// Never shrinks an existing disk image. When `resize2fs` is unavailable or
/// fails on the host, the backing file remains sparsely expanded and
/// `needs_online_grow` is set so the caller passes `mabox.grow_root=1` to
/// `mabox-guest-agent` PID 1.
///
/// # Errors
///
/// Returns [`io::Error`] if `target_size_mib` is out of bounds or the backing
/// image cannot be stat'd or extended.
pub fn expand_ext4_disk_image(
    disk_path: &Path,
    target_size_mib: u32,
) -> Result<DiskExpandReport, io::Error> {
    validate_disk_size_mib(target_size_mib)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    let previous_bytes = fs::metadata(disk_path)?.len();
    let target_bytes = u64::from(target_size_mib).saturating_mul(MIB);
    if target_bytes <= previous_bytes {
        return Ok(DiskExpandReport {
            previous_bytes,
            final_bytes: previous_bytes,
            resized_offline: false,
            needs_online_grow: false,
        });
    }
    let file = OpenOptions::new().write(true).open(disk_path)?;
    file.set_len(target_bytes)?;
    drop(file);

    let offline_disabled = env::var("MABOX_DISABLE_OFFLINE_RESIZE2FS")
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    if !offline_disabled
        && let Some(resize_bin) = find_resize2fs_bin()
        && let Ok(output) = Command::new(&resize_bin).arg("-f").arg(disk_path).output()
        && output.status.success()
    {
        return Ok(DiskExpandReport {
            previous_bytes,
            final_bytes: target_bytes,
            resized_offline: true,
            needs_online_grow: false,
        });
    }

    Ok(DiskExpandReport {
        previous_bytes,
        final_bytes: target_bytes,
        resized_offline: false,
        needs_online_grow: true,
    })
}

/// Computes the Linux `virtio-blk` device path for the `secondary_index`-th
/// non-root drive (`0` -> `/dev/vdb`, `1` -> `/dev/vdc`, ..., `24` ->
/// `/dev/vdz`, `25` -> `/dev/vdaa`, ...).
///
/// # Errors
///
/// Returns an error if `secondary_index` exceeds Linux `virtio-blk` naming
/// capacity (`> 700` drives).
pub fn virtio_blk_device_name(secondary_index: usize) -> Result<String, String> {
    // Index 0 in guest is rootfs (`/dev/vda`), so secondary drives start at 1.
    let drive_idx = secondary_index + 1;
    if drive_idx < 26 {
        let ch = char::from(b'a' + u8::try_from(drive_idx).unwrap_or(0));
        return Ok(format!("/dev/vd{ch}"));
    }
    let adjusted = drive_idx - 26;
    if adjusted >= 26 * 26 {
        return Err(format!(
            "too many attached virtio-blk drives ({drive_idx}); limit is 701"
        ));
    }
    let first = char::from(b'a' + u8::try_from(adjusted / 26).unwrap_or(0));
    let second = char::from(b'a' + u8::try_from(adjusted % 26).unwrap_or(0));
    Ok(format!("/dev/vd{first}{second}"))
}

/// Ensures `<sandbox_dir>/mounts/vfs_slab.pmem` exists with the default 16 MiB
/// 2 MiB-aligned sparse geometry without truncating an already-mapped file.
///
/// Used on Firecracker `Fork` and cross-node `Restore` so `PUT /snapshot/load`
/// can bind the relative `mounts/vfs_slab.pmem` backing path before host
/// `HostVsockVfsBridge` re-enables the slab on the post-restore `slab_epoch`.
///
/// # Errors
///
/// Returns an actionable error string when the directory or sparse file cannot
/// be created or sized.
pub fn ensure_vfs_pmem_slab_file(
    sandbox_dir: &Path,
    owner_trust_domain: Option<&str>,
    guest_device: impl Into<String>,
) -> Result<PreparedVfsPmemSlab, String> {
    let mounts_dir = sandbox_dir.join("mounts");
    fs::create_dir_all(&mounts_dir).map_err(|err| err.to_string())?;
    let slab_filename = "vfs_slab.pmem";
    let slab_path = mounts_dir.join(slab_filename);
    let slab_rel = format!("mounts/{slab_filename}");
    let slot_size_bytes = DEFAULT_PMEM_SLAB_SLOT_BYTES;
    let slot_count = DEFAULT_PMEM_SLAB_SLOT_COUNT;
    let total_bytes =
        align_up_pmem_2mib(u64::from(slot_count).saturating_mul(u64::from(slot_size_bytes)));
    let needs_create = !fs::metadata(&slab_path)
        .is_ok_and(|m| m.len() >= total_bytes && m.len().is_multiple_of(PMEM_ALIGNMENT_BYTES));
    if needs_create {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&slab_path)
            .map_err(|err| {
                format!(
                    "failed to open/create vfs pmem slab {}: {err}",
                    slab_path.display()
                )
            })?;
        file.set_len(total_bytes).map_err(|err| {
            format!(
                "failed to size vfs pmem slab {}: {err}",
                slab_path.display()
            )
        })?;
    }
    let owner_trust_domain = owner_trust_domain
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .unwrap_or("default")
        .to_owned();
    Ok(PreparedVfsPmemSlab {
        device_id: "vfs_slab".to_owned(),
        guest_device: guest_device.into(),
        relative_path: slab_rel,
        host_path: slab_path,
        owner_trust_domain,
        slot_size_bytes,
        slot_count,
    })
}

/// Computes the Linux `virtio-pmem` device path for the `pmem_index`-th
/// attached device (`0` -> `/dev/pmem0`, `1` -> `/dev/pmem1`, ...).
#[must_use]
pub fn virtio_pmem_device_name(pmem_index: usize) -> String {
    format!("/dev/pmem{pmem_index}")
}

/// Ensures `path` is sparsely padded up to an exact non-zero multiple of 2 MiB
/// (`PMEM_ALIGNMENT_BYTES`), as required by Firecracker `PUT /pmem/{id}` and
/// Linux `FS_DAX_PMD` 2 MiB hugepage mapping.
fn ensure_file_2mib_aligned(path: &Path) -> Result<u64, String> {
    let current = fs::metadata(path)
        .map_err(|err| format!("failed to stat pmem backing {}: {err}", path.display()))?
        .len();
    let aligned = align_up_pmem_2mib(current).max(PMEM_ALIGNMENT_BYTES);
    if aligned == current {
        return Ok(aligned);
    }
    let open_res = OpenOptions::new().write(true).open(path);
    let file = match open_res {
        Ok(f) => f,
        #[cfg(unix)]
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::metadata(path)
                .map_err(|e| format!("failed to stat pmem backing {}: {e}", path.display()))?
                .permissions();
            fs::set_permissions(path, fs::Permissions::from_mode(perms.mode() | 0o200)).map_err(
                |e| {
                    format!(
                        "failed to make sandbox-private pmem backing {} writable for 2 MiB padding: {e}",
                        path.display()
                    )
                },
            )?;
            OpenOptions::new().write(true).open(path).map_err(|e| {
                format!(
                    "failed to open pmem backing {} for 2 MiB alignment: {e}",
                    path.display()
                )
            })?
        }
        Err(err) => {
            return Err(format!(
                "failed to open pmem backing {} for 2 MiB alignment: {err}",
                path.display()
            ));
        }
    };
    file.set_len(aligned).map_err(|err| {
        format!(
            "failed to pad pmem backing {} to {aligned} bytes: {err}",
            path.display()
        )
    })?;
    Ok(aligned)
}

static SHARED_PMEM_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn shared_pmem_file_cache_key(src_path: &Path) -> Result<String, String> {
    let meta = fs::metadata(src_path)
        .map_err(|err| format!("failed to stat pmem source {}: {err}", src_path.display()))?;
    let canonical = fs::canonicalize(src_path).unwrap_or_else(|_| src_path.to_path_buf());
    let (mtime_secs, mtime_nanos) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or((0_u64, 0_u32), |d| (d.as_secs(), d.subsec_nanos()));
    let key_material = format!(
        "pmem-file:{}:{}:{mtime_secs}:{mtime_nanos}",
        canonical.to_string_lossy(),
        meta.len()
    );
    let digest = Digest::from_bytes(key_material.as_bytes());
    Ok(format!("file-{}.pmem", &digest.as_str()[..32]))
}

/// Materializes an immutable 2 MiB-aligned read-only `virtio-pmem` backing file
/// at `dst_host_path`.
///
/// When `shared_cache_dir` is provided, populates a trust-domain-sharded
/// (`INV-SEC9`) read-only 2 MiB-aligned cache entry via race-safe
/// create-if-not-exists `hard_link` publication and hard-links `dst_host_path`
/// to that exact same host `inode`. Concurrent microVMs in the same
/// trust domain therefore share one Linux host page cache (`inode->i_mapping`)
/// without mutating source CAS blobs or sharing physical pages across
/// trust domains.
///
/// Falls back transparently to a sandbox-private `clone_file_cow` + 2 MiB
/// padding when `shared_cache_dir` is `None` or `hard_link` crosses filesystem
/// boundaries (`EXDEV`).
fn materialize_pmem_ro_backing(
    src_path: &Path,
    dst_host_path: &Path,
    shared_cache_dir: Option<&Path>,
    tenant: Option<&str>,
    cache_filename: &str,
) -> Result<(), String> {
    if let Some(cache_root) = shared_cache_dir {
        let td_scope = tenant
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .unwrap_or("default");
        let td_hash = Digest::from_bytes(format!("pmem-ro-td:{td_scope}").as_bytes());
        let td_dir = cache_root.join(format!("td-{}", &td_hash.as_str()[..16]));
        if fs::create_dir_all(&td_dir).is_ok() {
            let cached_path = td_dir.join(cache_filename);
            let already_ready = fs::metadata(&cached_path).is_ok_and(|m| {
                m.is_file()
                    && m.len() >= PMEM_ALIGNMENT_BYTES
                    && m.len().is_multiple_of(PMEM_ALIGNMENT_BYTES)
            });
            let cache_populated = if already_ready {
                true
            } else {
                let seq = SHARED_PMEM_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let tmp_path = td_dir.join(format!(
                    ".{cache_filename}.tmp-{}-{seq}",
                    std::process::id()
                ));
                let staged = clone_file_cow(src_path, &tmp_path)
                    .map_err(|err| err.to_string())
                    .and_then(|_| ensure_file_2mib_aligned(&tmp_path).map(|_| ()));
                if staged.is_ok() {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o444));
                    }
                    // Publish with create-if-not-exists `hard_link` so concurrent
                    // cold-boot racers converge on the exact same winning inode.
                    let published = match fs::hard_link(&tmp_path, &cached_path) {
                        Ok(()) => true,
                        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => true,
                        Err(_) => false,
                    };
                    let _ = fs::remove_file(&tmp_path);
                    published
                } else {
                    let _ = fs::remove_file(&tmp_path);
                    false
                }
            };
            if cache_populated {
                let _ = fs::remove_file(dst_host_path);
                if fs::hard_link(&cached_path, dst_host_path).is_ok() {
                    return Ok(());
                }
            }
        }
    }

    clone_file_cow(src_path, dst_host_path)
        .map_err(|err| format!("failed to clone pmem image {}: {err}", src_path.display()))?;
    ensure_file_2mib_aligned(dst_host_path)?;
    Ok(())
}

fn validate_cmdline_path(path: &str, label: &str) -> Result<(), String> {
    if !path.starts_with('/') || path.len() < 2 {
        return Err(format!("{label} {path:?} must be a non-root absolute path"));
    }
    if path.bytes().any(|b| {
        b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b':' | b',' | b'=' | b'"')
    }) {
        return Err(format!(
            "{label} {path:?} contains characters disallowed in kernel boot_args"
        ));
    }
    Ok(())
}

/// Encodes `grow_root` and guest mount/vault directives as space-separated
/// Linux kernel command-line tokens understood by `mabox-guest-agent` PID 1.
///
/// # Errors
///
/// Returns an error when any mount or vault path contains characters that are
/// unsafe for kernel command-line tokenization.
pub fn encode_guest_mount_boot_args(
    directives: &[GuestMountDirective],
    grow_root: bool,
) -> Result<String, String> {
    let mut tokens = Vec::new();
    if grow_root {
        tokens.push("mabox.grow_root=1".to_owned());
    }
    for directive in directives {
        match directive {
            GuestMountDirective::Tmpfs {
                mount_path,
                read_only,
            } => {
                validate_cmdline_path(mount_path, "tmpfs mount_path")?;
                let mode = if *read_only { "ro" } else { "rw" };
                tokens.push(format!("mabox.mount=tmpfs:{mount_path}:{mode}"));
            }
            GuestMountDirective::Blk {
                device,
                mount_path,
                mode,
            } => {
                validate_cmdline_path(device, "block device")?;
                validate_cmdline_path(mount_path, "block mount_path")?;
                tokens.push(format!(
                    "mabox.mount=blk:{device}:{mount_path}:{}",
                    mode.as_boot_arg()
                ));
            }
            GuestMountDirective::VaultBind {
                source_path,
                target_path,
            } => {
                validate_cmdline_path(source_path, "vault source_path")?;
                validate_cmdline_path(target_path, "vault target_path")?;
                tokens.push(format!("mabox.vault={source_path}:{target_path}"));
            }
            GuestMountDirective::BindReadOnly {
                source_path,
                target_path,
            } => {
                validate_cmdline_path(source_path, "bind source_path")?;
                validate_cmdline_path(target_path, "bind target_path")?;
                tokens.push(format!("mabox.bind={source_path}:{target_path}"));
            }
            GuestMountDirective::Pmem {
                device,
                mount_path,
                ephemeral,
            } => {
                validate_cmdline_path(device, "pmem device")?;
                validate_cmdline_path(mount_path, "pmem mount_path")?;
                let mode = if *ephemeral { "ephemeral" } else { "ro" };
                tokens.push(format!("mabox.mount=pmem:{device}:{mount_path}:{mode}"));
            }
            GuestMountDirective::Vfs {
                mount_id,
                mount_path,
                read_only,
            } => {
                validate_cmdline_path(mount_path, "vfs mount_path")?;
                let mode = if *read_only { "ro" } else { "rw" };
                tokens.push(format!("mabox.mount=vfs:{mount_id}:{mount_path}:{mode}"));
            }
        }
    }
    Ok(tokens.join(" "))
}

/// Appends `extra` boot-arg tokens onto `base` with single-space separation.
#[must_use]
pub fn append_boot_args(base: &str, extra: &str) -> String {
    let base = base.trim();
    let extra = extra.trim();
    if extra.is_empty() {
        return base.to_owned();
    }
    if base.is_empty() {
        return extra.to_owned();
    }
    format!("{base} {extra}")
}

fn normalize_hide_path(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("./")
        .trim_matches('/')
        .to_owned()
}

fn should_hide(rel_slash: &str, hides: &[String]) -> bool {
    hides
        .iter()
        .any(|h| !h.is_empty() && (rel_slash == h || rel_slash.starts_with(&format!("{h}/"))))
}

fn copy_dir_with_hide_paths(
    src_root: &Path,
    dst_root: &Path,
    hide_paths: &[String],
) -> Result<(), String> {
    let canonical_src = fs::canonicalize(src_root).map_err(|err| {
        format!(
            "failed to canonicalize shadow source {}: {err}",
            src_root.display()
        )
    })?;
    fs::create_dir_all(dst_root).map_err(|err| {
        format!(
            "failed to create shadow staging dir {}: {err}",
            dst_root.display()
        )
    })?;
    let normalized_hides: Vec<String> = hide_paths
        .iter()
        .map(|h| normalize_hide_path(h))
        .filter(|h| !h.is_empty())
        .collect();

    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let src_dir = if rel.as_os_str().is_empty() {
            canonical_src.clone()
        } else {
            canonical_src.join(&rel)
        };
        let entries = fs::read_dir(&src_dir)
            .map_err(|err| format!("failed to read shadow dir {}: {err}", src_dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|err| format!("shadow dir entry error: {err}"))?;
            let name = entry.file_name();
            let child_rel = if rel.as_os_str().is_empty() {
                PathBuf::from(&name)
            } else {
                rel.join(&name)
            };
            let rel_slash = child_rel
                .components()
                .filter_map(|c| match c {
                    Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/");
            if should_hide(&rel_slash, &normalized_hides) {
                continue;
            }
            let src_path = entry.path();
            let meta = fs::symlink_metadata(&src_path).map_err(|err| {
                format!("failed to stat shadow entry {}: {err}", src_path.display())
            })?;
            let dst_path = dst_root.join(&child_rel);
            if meta.file_type().is_symlink() {
                // Skip symlinks that resolve outside `canonical_src` or into
                // hidden paths (`hide_paths`) to prevent host or secret leak.
                if let Ok(resolved) = fs::canonicalize(&src_path)
                    && let Ok(rel_resolved) = resolved.strip_prefix(&canonical_src)
                    && resolved.is_file()
                {
                    let resolved_slash = rel_resolved
                        .components()
                        .filter_map(|c| match c {
                            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                        .join("/");
                    if !should_hide(&resolved_slash, &normalized_hides) {
                        if let Some(parent) = dst_path.parent() {
                            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
                        }
                        fs::copy(&resolved, &dst_path).map_err(|err| {
                            format!("failed to copy shadow file {}: {err}", resolved.display())
                        })?;
                    }
                }
                continue;
            }
            if meta.file_type().is_dir() {
                fs::create_dir_all(&dst_path).map_err(|err| err.to_string())?;
                stack.push(child_rel);
            } else if meta.file_type().is_file() {
                if let Some(parent) = dst_path.parent() {
                    fs::create_dir_all(parent).map_err(|err| err.to_string())?;
                }
                fs::copy(&src_path, &dst_path).map_err(|err| {
                    format!("failed to copy shadow file {}: {err}", src_path.display())
                })?;
            }
        }
    }
    Ok(())
}

fn resolve_builtin_vault_secret(
    vault: &VaultRef,
    secret_overrides: &BTreeMap<String, String>,
    resolver: &SecretResolver,
    tenant: Option<&str>,
) -> Result<Option<SecretBytes>, String> {
    resolver
        .resolve_vault_or_defer(vault, secret_overrides, tenant)
        .map_err(|err| format!("vault {} secret resolution failed: {err}", vault.name))
}

fn unique_temp_dir(parent: &Path, prefix: &str) -> Result<PathBuf, String> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = parent.join(format!(".{prefix}-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir)
        .map_err(|err| format!("failed to create staging dir {}: {err}", dir.display()))?;
    Ok(dir)
}

/// Returns `true` when `policy` has any mount, harness, or package cache layer
/// eligible for `virtio-pmem` DAX auto-promotion.
#[must_use]
pub(crate) fn policy_may_use_pmem(policy: &SandboxPolicy) -> bool {
    policy.resolved_harness.is_some()
        || !policy.resolved_package_caches.is_empty()
        || policy.mounts.iter().any(|m| {
            matches!(
                m.kind,
                MountKind::Shadow
                    | MountKind::ObjectStore
                    | MountKind::OciImage
                    | MountKind::VirtualFs
            )
        })
}

/// Returns `true` when `policy` requires the guest VFS / `virtio-fs` bridge.
#[must_use]
pub(crate) fn policy_has_vfs_mounts(policy: &SandboxPolicy) -> bool {
    policy.mounts.iter().any(|m| {
        matches!(
            m.kind,
            MountKind::ObjectStore | MountKind::OciImage | MountKind::VirtualFs
        ) || (m.kind == MountKind::Volume
            && m.volume
                .as_ref()
                .is_some_and(mabox_control::is_colocated_shared_posix_mount))
    }) || policy
        .resolved_harness
        .as_ref()
        .is_some_and(|h| h.artifact_ref.starts_with("oci://"))
        || policy
            .resolved_package_caches
            .iter()
            .any(|c| c.artifact_ref.starts_with("oci://"))
}

/// Counts Route A read-only/ephemeral `virtio-pmem` devices attached ahead of
/// `vfs_slab` so guest `/dev/pmemN` indices stay deterministic across restore.
#[must_use]
pub(crate) fn count_prior_pmem_devices(policy: &SandboxPolicy) -> usize {
    let shadow_pmem = policy
        .mounts
        .iter()
        .filter(|m| {
            m.kind == MountKind::Shadow
                && (m.read_only
                    || matches!(
                        m.write_mode,
                        MountWriteMode::ReadOnly | MountWriteMode::Ephemeral
                    ))
        })
        .count();
    let harness_pmem = usize::from(
        policy
            .resolved_harness
            .as_ref()
            .is_some_and(|h| !h.artifact_ref.starts_with("oci://")),
    );
    let pkg_cache_pmem = policy
        .resolved_package_caches
        .iter()
        .filter(|c| !c.artifact_ref.starts_with("oci://"))
        .count();
    shadow_pmem + harness_pmem + pkg_cache_pmem
}

/// Prepares all native Firecracker mounts and built-in `VaultRef` secret
/// drives under `<sandbox_dir>/mounts/`, using host environment secret resolver
/// configuration.
///
/// # Errors
///
/// Returns an actionable error string when a mount source or secret cannot be
/// materialized or validated.
pub fn prepare_firecracker_mounts(
    storage: &LayerStore,
    sandbox_dir: &Path,
    policy: &SandboxPolicy,
    secret_overrides: &BTreeMap<String, String>,
    options: &PrepareMountsOptions,
) -> Result<PreparedFirecrackerMounts, String> {
    let resolver = SecretResolver::from_env();
    let tenant = policy.labels.get("mabox.tenant").map(String::as_str);
    prepare_firecracker_mounts_with_resolver(
        storage,
        sandbox_dir,
        policy,
        secret_overrides,
        options,
        &resolver,
        tenant,
    )
}

/// Prepares all native Firecracker mounts and `VaultRef` secret drives under
/// `<sandbox_dir>/mounts/` using an explicit [`SecretResolver`] and optional
/// `tenant` isolation scope.
///
/// # Errors
///
/// Returns an actionable error string when a mount source or secret cannot be
/// materialized or violates tenant isolation.
#[allow(clippy::too_many_lines)]
pub fn prepare_firecracker_mounts_with_resolver(
    storage: &LayerStore,
    sandbox_dir: &Path,
    policy: &SandboxPolicy,
    secret_overrides: &BTreeMap<String, String>,
    options: &PrepareMountsOptions,
    resolver: &SecretResolver,
    tenant: Option<&str>,
) -> Result<PreparedFirecrackerMounts, String> {
    let mut out = PreparedFirecrackerMounts::default();
    let mounts_dir = sandbox_dir.join("mounts");
    let mut needs_mounts_dir = false;

    for (idx, mount) in policy.mounts.iter().enumerate() {
        match mount.kind {
            MountKind::Memory => {
                let read_only = mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
                out.directives.push(GuestMountDirective::Tmpfs {
                    mount_path: mount.mount_path.clone(),
                    read_only,
                });
            }
            MountKind::HostPath => {
                out.needs_external_mount_hook = true;
            }
            MountKind::Shadow => {
                if !needs_mounts_dir {
                    fs::create_dir_all(&mounts_dir).map_err(|err| err.to_string())?;
                    needs_mounts_dir = true;
                }
                let filename = format!("shadow_{idx}.ext4");
                let host_path = mounts_dir.join(&filename);
                let relative_path = format!("mounts/{filename}");
                let read_only = mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
                let (drive_ro, guest_mode) = if read_only {
                    (true, BlkGuestMountMode::ReadOnly)
                } else if mount.write_mode == MountWriteMode::Ephemeral {
                    (true, BlkGuestMountMode::Ephemeral)
                } else {
                    (false, BlkGuestMountMode::ReadWrite)
                };
                let use_pmem_dax = options.enable_pmem_dax && drive_ro;

                if let Some(cas_hex) = mount.source.strip_prefix("cas://") {
                    let hex = cas_hex.strip_prefix("sha256:").unwrap_or(cas_hex);
                    let digest = Digest::parse(hex).map_err(|err| {
                        format!("invalid shadow mount CAS digest {}: {err}", mount.source)
                    })?;
                    let (_blob, blob_path) = storage.ensure_blob_local(&digest).map_err(|err| {
                        format!(
                            "failed to fetch shadow mount {} blob {}: {err}",
                            mount.name, mount.source
                        )
                    })?;
                    if use_pmem_dax {
                        let cache_name = format!("cas-{}.pmem", digest.as_str());
                        materialize_pmem_ro_backing(
                            &blob_path,
                            &host_path,
                            options.shared_pmem_cache_dir.as_deref(),
                            tenant,
                            &cache_name,
                        )?;
                    } else {
                        clone_file_cow(&blob_path, &host_path)
                            .map_err(|err| format!("failed to clone shadow ext4: {err}"))?;
                    }
                } else {
                    let src = Path::new(&mount.source);
                    if src.is_file() {
                        if use_pmem_dax {
                            let cache_name = shared_pmem_file_cache_key(src)?;
                            materialize_pmem_ro_backing(
                                src,
                                &host_path,
                                options.shared_pmem_cache_dir.as_deref(),
                                tenant,
                                &cache_name,
                            )?;
                        } else {
                            clone_file_cow(src, &host_path).map_err(|err| {
                                format!("failed to clone shadow image {}: {err}", src.display())
                            })?;
                        }
                    } else if src.is_dir() {
                        let stage = unique_temp_dir(&mounts_dir, &format!("shadow-stage-{idx}"))?;
                        let copy_res = copy_dir_with_hide_paths(src, &stage, &mount.hide_paths);
                        if let Err(err) = copy_res {
                            let _ = fs::remove_dir_all(&stage);
                            return Err(err);
                        }
                        let pack_res = pack_ext4_rootfs(
                            &stage,
                            &host_path,
                            &Ext4PackOptions {
                                min_size_mib: MIN_DISK_SIZE_MIB,
                                headroom_mib: 64,
                                label: format!("shadow-{idx}"),
                                mke2fs_bin: options.mke2fs_bin.clone(),
                                ..Ext4PackOptions::default()
                            },
                        );
                        let _ = fs::remove_dir_all(&stage);
                        pack_res.map_err(|err| {
                            format!(
                                "failed to pack shadow mount {} from {}: {err}",
                                mount.name,
                                src.display()
                            )
                        })?;
                        if use_pmem_dax {
                            ensure_file_2mib_aligned(&host_path)?;
                        }
                    } else {
                        return Err(format!(
                            "shadow mount {} source {} does not exist",
                            mount.name, mount.source
                        ));
                    }
                }

                if use_pmem_dax {
                    // Route A auto-promotion: immutable read-only / ephemeral lowerdir
                    // shadow images promote from `virtio-blk` to 2 MiB-aligned `virtio-pmem` DAX.
                    ensure_file_2mib_aligned(&host_path)?;
                    let pmem_dev = virtio_pmem_device_name(out.pmem_devices.len());
                    out.pmem_devices.push(PreparedPmemDevice {
                        id: format!("shadow_{idx}"),
                        relative_path,
                        host_path,
                        read_only: true,
                    });
                    out.directives.push(GuestMountDirective::Pmem {
                        device: pmem_dev,
                        mount_path: mount.mount_path.clone(),
                        ephemeral: guest_mode == BlkGuestMountMode::Ephemeral,
                    });
                } else {
                    let dev = virtio_blk_device_name(out.drives.len())?;
                    out.drives.push(PreparedDrive {
                        drive_id: format!("shadow_{idx}"),
                        relative_path,
                        host_path,
                        is_read_only: drive_ro,
                        is_ephemeral: mount.write_mode == MountWriteMode::Ephemeral,
                        is_persistent_volume: false,
                    });
                    out.directives.push(GuestMountDirective::Blk {
                        device: dev,
                        mount_path: mount.mount_path.clone(),
                        mode: guest_mode,
                    });
                }
            }
            MountKind::Block => {
                return Err(format!(
                    "mount {} uses MountKind::Block which is only supported on local Apple VZ microVMs (use MountKind::Shadow or MountKind::Volume on Firecracker)",
                    mount.name
                ));
            }
            MountKind::Volume => {
                let cfg = mount.volume.as_ref().ok_or_else(|| {
                    format!(
                        "mount {} uses MountKind::Volume without volume configuration",
                        mount.name
                    )
                })?;
                match cfg.driver {
                    VolumeDriverKind::BlockUblk => {
                        if !needs_mounts_dir {
                            fs::create_dir_all(&mounts_dir).map_err(|err| err.to_string())?;
                            needs_mounts_dir = true;
                        }
                        let safe_tenant =
                            sanitize_volume_path_segment(tenant.unwrap_or("default"), "tenant")?;
                        let safe_volume_id =
                            sanitize_volume_path_segment(&cfg.volume_id, "volume_id")?;
                        let volumes_root = resolve_volumes_root(storage, options);
                        let vol_path = resolve_persistent_volume_backing_path(
                            &volumes_root,
                            &safe_tenant,
                            &safe_volume_id,
                        );
                        ensure_persistent_volume_image(&vol_path, cfg.size_mib, options)?;

                        let filename = format!("volume_{idx}.img");
                        let sandbox_link = mounts_dir.join(&filename);
                        link_persistent_volume_into_sandbox(&vol_path, &sandbox_link)?;

                        let read_only =
                            mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
                        let guest_mode = if read_only {
                            BlkGuestMountMode::ReadOnly
                        } else {
                            BlkGuestMountMode::PersistentReadWrite
                        };
                        let dev = virtio_blk_device_name(out.drives.len())?;
                        out.drives.push(PreparedDrive {
                            drive_id: format!("vol_{idx}"),
                            relative_path: format!("mounts/{filename}"),
                            host_path: vol_path,
                            is_read_only: read_only,
                            is_ephemeral: false,
                            is_persistent_volume: true,
                        });
                        out.directives.push(GuestMountDirective::Blk {
                            device: dev,
                            mount_path: mount.mount_path.clone(),
                            mode: guest_mode,
                        });
                    }
                    VolumeDriverKind::SharedPosix => {
                        if let Some(ep) = cfg
                            .shared_posix
                            .as_ref()
                            .and_then(|c| c.endpoint.as_deref())
                            .filter(|e| !e.trim().is_empty())
                        {
                            return Err(format!(
                                "mount {} uses VolumeDriverKind::SharedPosix (volume {:?}, endpoint {ep:?}) which is reserved for the external PD-split POSIX FS (#147)",
                                mount.name, cfg.volume_id
                            ));
                        }
                        let subpath = match cfg
                            .shared_posix
                            .as_ref()
                            .and_then(|c| c.subpath.as_deref())
                            .filter(|s| !s.trim().is_empty())
                        {
                            Some(raw) => {
                                Some(mabox_control::validate_shared_posix_subpath(raw).map_err(
                                    |err| {
                                        format!(
                                            "mount {} invalid shared_posix subpath {raw:?}: {err}",
                                            mount.name
                                        )
                                    },
                                )?)
                            }
                            None => None,
                        };
                        let mount_id = u32::try_from(out.vfs_mounts.len() + 1)
                            .map_err(|_| "too many VFS mounts on sandbox".to_owned())?;
                        let read_only =
                            mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
                        out.vfs_mounts.push(PreparedVfsMount {
                            mount_id,
                            mount_name: mount.name.clone(),
                            mount_path: mount.mount_path.clone(),
                            read_only,
                            shared_posix: Some(PreparedSharedPosixVolume {
                                volume_id: cfg.volume_id.clone(),
                                size_mib: cfg.size_mib,
                                epoch: cfg.epoch,
                                subpath,
                                forked_from: cfg.forked_from.clone(),
                            }),
                        });
                        out.directives.push(GuestMountDirective::Vfs {
                            mount_id,
                            mount_path: mount.mount_path.clone(),
                            read_only,
                        });
                    }
                }
            }
            MountKind::ObjectStore | MountKind::OciImage | MountKind::VirtualFs => {
                let mount_id = u32::try_from(out.vfs_mounts.len() + 1)
                    .map_err(|_| "too many VFS mounts on sandbox".to_owned())?;
                let read_only = match mount.kind {
                    MountKind::ObjectStore => {
                        mount.read_only
                            || mount
                                .object_store
                                .as_ref()
                                .is_none_or(|cfg| cfg.permissions.is_read_only())
                    }
                    MountKind::OciImage => {
                        mount.read_only
                            || mount
                                .oci_image
                                .as_ref()
                                .is_none_or(|cfg| !cfg.ephemeral_cow)
                    }
                    MountKind::VirtualFs => {
                        mount.read_only || mount.write_mode == MountWriteMode::ReadOnly
                    }
                    _ => true,
                };
                out.vfs_mounts.push(PreparedVfsMount {
                    mount_id,
                    mount_name: mount.name.clone(),
                    mount_path: mount.mount_path.clone(),
                    read_only,
                    shared_posix: None,
                });
                out.directives.push(GuestMountDirective::Vfs {
                    mount_id,
                    mount_path: mount.mount_path.clone(),
                    read_only,
                });
            }
        }
    }

    // Materialize optional pluggable read-only harness bundle (ADR-020) and any
    // declared `override_paths` read-only bind directives.
    if let Some(harness) = &policy.resolved_harness {
        harness
            .validate()
            .map_err(|err| format!("invalid resolved_harness: {err}"))?;
        if harness.artifact_ref.starts_with("oci://") {
            let mount_id = u32::try_from(out.vfs_mounts.len() + 1)
                .map_err(|_| "too many VFS mounts on sandbox".to_owned())?;
            out.vfs_mounts.push(PreparedVfsMount {
                mount_id,
                mount_name: "harness".to_owned(),
                mount_path: harness.mount_path.clone(),
                read_only: true,
                shared_posix: None,
            });
            out.directives.push(GuestMountDirective::Vfs {
                mount_id,
                mount_path: harness.mount_path.clone(),
                read_only: true,
            });
        } else {
            if !needs_mounts_dir {
                fs::create_dir_all(&mounts_dir).map_err(|err| err.to_string())?;
                needs_mounts_dir = true;
            }
            let filename = "harness.ext4";
            let host_path = mounts_dir.join(filename);
            let relative_path = format!("mounts/{filename}");
            if let Some(cas_hex) = harness.artifact_ref.strip_prefix("cas://") {
                let hex = cas_hex.strip_prefix("sha256:").unwrap_or(cas_hex);
                let digest = Digest::parse(hex).map_err(|err| {
                    format!("invalid harness CAS digest {}: {err}", harness.artifact_ref)
                })?;
                let (_blob, blob_path) = storage.ensure_blob_local(&digest).map_err(|err| {
                    format!(
                        "failed to fetch harness {} blob {}: {err}",
                        harness.harness_ref, harness.artifact_ref
                    )
                })?;
                if options.enable_pmem_dax {
                    let cache_name = format!("cas-{}.pmem", digest.as_str());
                    materialize_pmem_ro_backing(
                        &blob_path,
                        &host_path,
                        options.shared_pmem_cache_dir.as_deref(),
                        tenant,
                        &cache_name,
                    )?;
                } else {
                    clone_file_cow(&blob_path, &host_path)
                        .map_err(|err| format!("failed to clone harness ext4: {err}"))?;
                }
            } else {
                let src = Path::new(&harness.artifact_ref);
                if src.is_file() {
                    if options.enable_pmem_dax {
                        let cache_name = shared_pmem_file_cache_key(src)?;
                        materialize_pmem_ro_backing(
                            src,
                            &host_path,
                            options.shared_pmem_cache_dir.as_deref(),
                            tenant,
                            &cache_name,
                        )?;
                    } else {
                        clone_file_cow(src, &host_path).map_err(|err| {
                            format!("failed to clone harness image {}: {err}", src.display())
                        })?;
                    }
                } else if src.is_dir() {
                    let pack_res = pack_ext4_rootfs(
                        src,
                        &host_path,
                        &Ext4PackOptions {
                            min_size_mib: MIN_DISK_SIZE_MIB,
                            headroom_mib: 16,
                            label: "mabox-harness".to_owned(),
                            mke2fs_bin: options.mke2fs_bin.clone(),
                            ..Ext4PackOptions::default()
                        },
                    );
                    pack_res.map_err(|err| {
                        format!(
                            "failed to pack harness {} from {}: {err}",
                            harness.harness_ref,
                            src.display()
                        )
                    })?;
                } else {
                    return Err(format!(
                        "harness {} artifact {} does not exist",
                        harness.harness_ref, harness.artifact_ref
                    ));
                }
            }
            if options.enable_pmem_dax {
                // Route A auto-promotion: immutable read-only harness ext4 bundle
                // promotes to 2 MiB-aligned `virtio-pmem` DAX.
                ensure_file_2mib_aligned(&host_path)?;
                let pmem_dev = virtio_pmem_device_name(out.pmem_devices.len());
                out.pmem_devices.push(PreparedPmemDevice {
                    id: "harness".to_owned(),
                    relative_path,
                    host_path,
                    read_only: true,
                });
                out.directives.push(GuestMountDirective::Pmem {
                    device: pmem_dev,
                    mount_path: harness.mount_path.clone(),
                    ephemeral: false,
                });
            } else {
                let dev = virtio_blk_device_name(out.drives.len())?;
                out.drives.push(PreparedDrive {
                    drive_id: "harness".to_owned(),
                    relative_path,
                    host_path,
                    is_read_only: true,
                    is_ephemeral: false,
                    is_persistent_volume: false,
                });
                out.directives.push(GuestMountDirective::Blk {
                    device: dev,
                    mount_path: harness.mount_path.clone(),
                    mode: BlkGuestMountMode::ReadOnly,
                });
            }
        }
        for (source_path, target_path) in harness.override_bindings() {
            out.directives.push(GuestMountDirective::BindReadOnly {
                source_path,
                target_path,
            });
        }
    }

    // Materialize optional host-managed read-only package-manager cache layers
    // mounted beneath guest-private writable overlays (Issue #106, INV-SEC10).
    if !policy.resolved_package_caches.is_empty() {
        let mount_paths: Vec<&str> = policy
            .resolved_package_caches
            .iter()
            .map(|l| l.mount_path.as_str())
            .collect();
        mabox_control::validate_package_cache_mount_set(&mount_paths)
            .map_err(|err| format!("invalid resolved_package_caches mount set: {err}"))?;
        for (idx, layer) in policy.resolved_package_caches.iter().enumerate() {
            layer.validate(tenant).map_err(|err| {
                format!("invalid resolved_package_cache {}: {err}", layer.cache_ref)
            })?;
            if layer.artifact_ref.starts_with("oci://") {
                let mount_id = u32::try_from(out.vfs_mounts.len() + 1)
                    .map_err(|_| "too many VFS mounts on sandbox".to_owned())?;
                out.vfs_mounts.push(PreparedVfsMount {
                    mount_id,
                    mount_name: format!("pkg_cache_{idx}"),
                    mount_path: layer.mount_path.clone(),
                    read_only: true,
                    shared_posix: None,
                });
                out.directives.push(GuestMountDirective::Vfs {
                    mount_id,
                    mount_path: layer.mount_path.clone(),
                    read_only: true,
                });
            } else {
                fs::create_dir_all(&mounts_dir).map_err(|err| err.to_string())?;
                needs_mounts_dir = true;
                let (ext4_src, verified_sha) =
                    crate::package_cache::materialize_package_cache_ext4(
                        storage,
                        layer,
                        tenant,
                        options.mke2fs_bin.as_deref(),
                    )?;
                let filename = format!("pkg_cache_{idx}.ext4");
                let host_path = mounts_dir.join(&filename);
                let relative_path = format!("mounts/{filename}");
                if options.enable_pmem_dax {
                    let pmem_tenant = if layer.scope.is_public_immutable() {
                        None
                    } else {
                        tenant
                    };
                    let cache_name = format!("pkg-{verified_sha}.pmem");
                    materialize_pmem_ro_backing(
                        &ext4_src,
                        &host_path,
                        options.shared_pmem_cache_dir.as_deref(),
                        pmem_tenant,
                        &cache_name,
                    )?;
                    ensure_file_2mib_aligned(&host_path)?;
                    let pmem_dev = virtio_pmem_device_name(out.pmem_devices.len());
                    out.pmem_devices.push(PreparedPmemDevice {
                        id: format!("pkg_cache_{idx}"),
                        relative_path,
                        host_path,
                        read_only: true,
                    });
                    out.directives.push(GuestMountDirective::Pmem {
                        device: pmem_dev,
                        mount_path: layer.mount_path.clone(),
                        ephemeral: true,
                    });
                } else {
                    clone_file_cow(&ext4_src, &host_path).map_err(|err| {
                        format!(
                            "failed to clone package cache {} ext4: {err}",
                            layer.cache_ref
                        )
                    })?;
                    let dev = virtio_blk_device_name(out.drives.len())?;
                    out.drives.push(PreparedDrive {
                        drive_id: format!("pkg_cache_{idx}"),
                        relative_path,
                        host_path,
                        is_read_only: true,
                        is_ephemeral: true,
                        is_persistent_volume: false,
                    });
                    out.directives.push(GuestMountDirective::Blk {
                        device: dev,
                        mount_path: layer.mount_path.clone(),
                        mode: BlkGuestMountMode::Ephemeral,
                    });
                }
            }
        }
    }

    // Resolve built-in & native external VaultRef entries (`env://`, `file://`,
    // `vault://`, `gcp://`, `aws-sm://`, or `secret_overrides`) into a single
    // shared read-only ext4 drive; flag unconfigured/custom external URI schemes
    // so `apply_policy_hooks` delegates to `MABOX_VAULT_HOOK` (or fails closed).
    let mut builtin_secrets: Vec<(String, SecretBytes)> = Vec::new();
    for vault in &policy.vaults {
        if let Some(bytes) =
            resolve_builtin_vault_secret(vault, secret_overrides, resolver, tenant)?
        {
            builtin_secrets.push((vault.mount_path.clone(), bytes));
        } else {
            out.needs_external_vault_hook = true;
        }
    }
    if !builtin_secrets.is_empty() {
        if !needs_mounts_dir {
            fs::create_dir_all(&mounts_dir).map_err(|err| err.to_string())?;
        }
        let stage = unique_temp_dir(&mounts_dir, "vaults-stage")?;
        let mut vault_binds = Vec::with_capacity(builtin_secrets.len());
        for (idx, (target_path, bytes)) in builtin_secrets.into_iter().enumerate() {
            let entry_name = format!("s{idx}");
            let staged_file = stage.join(&entry_name);
            if let Err(err) = write_secret_file_0400(&staged_file, bytes.as_bytes()) {
                let _ = fs::remove_dir_all(&stage);
                return Err(err);
            }
            drop(bytes);
            vault_binds.push(GuestMountDirective::VaultBind {
                source_path: format!("{VAULT_MOUNT_DIR}/{entry_name}"),
                target_path,
            });
        }
        let host_path = mounts_dir.join("vaults.ext4");
        let pack_res = pack_ext4_rootfs(
            &stage,
            &host_path,
            &Ext4PackOptions {
                size_mib: Some(MIN_DISK_SIZE_MIB),
                min_size_mib: MIN_DISK_SIZE_MIB,
                headroom_mib: 0,
                label: "mabox-vaults".to_owned(),
                mke2fs_bin: options.mke2fs_bin.clone(),
                ..Ext4PackOptions::default()
            },
        );
        let _ = fs::remove_dir_all(&stage);
        pack_res.map_err(|err| format!("failed to pack built-in vault secret drive: {err}"))?;

        let dev = virtio_blk_device_name(out.drives.len())?;
        out.drives.push(PreparedDrive {
            drive_id: "vaults".to_owned(),
            relative_path: "mounts/vaults.ext4".to_owned(),
            host_path,
            is_read_only: true,
            is_ephemeral: false,
            is_persistent_volume: false,
        });
        out.directives.push(GuestMountDirective::Blk {
            device: dev,
            mount_path: VAULT_MOUNT_DIR.to_owned(),
            mode: BlkGuestMountMode::ReadOnly,
        });
        out.directives.extend(vault_binds);
    }

    // Route B auto-promotion: when Firecracker supports `virtio-pmem` and the
    // sandbox attaches host-managed `mabox-vfs` mounts, prepare a dedicated
    // per-TrustDomain 2 MiB-aligned sparse read-only Chunk Slab (`16 MiB` =
    // `64 × 256 KiB`) for zero-copy `FUSE-over-vsock:1028` read delivery
    // (`INV-S26`, `INV-SEC9`). PID 1 does not mount this raw block device;
    // `GuestVfsBridge` opens it on `PmemSlabEnable`.
    if options.enable_pmem_dax && out.vfs_mounts.iter().any(|m| m.shared_posix.is_none()) {
        if !needs_mounts_dir {
            fs::create_dir_all(&mounts_dir).map_err(|err| err.to_string())?;
        }
        let owner_trust_domain = tenant
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .unwrap_or("default")
            .to_owned();
        let slab_filename = "vfs_slab.pmem";
        let slab_path = mounts_dir.join(slab_filename);
        let slab_rel = format!("mounts/{slab_filename}");
        let slot_size_bytes = DEFAULT_PMEM_SLAB_SLOT_BYTES;
        let slot_count = DEFAULT_PMEM_SLAB_SLOT_COUNT;
        let total_bytes =
            align_up_pmem_2mib(u64::from(slot_count).saturating_mul(u64::from(slot_size_bytes)));
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&slab_path)
            .map_err(|err| {
                format!(
                    "failed to create vfs pmem slab {}: {err}",
                    slab_path.display()
                )
            })?;
        file.set_len(total_bytes).map_err(|err| {
            format!(
                "failed to size vfs pmem slab {}: {err}",
                slab_path.display()
            )
        })?;
        let guest_device = virtio_pmem_device_name(out.pmem_devices.len());
        out.pmem_devices.push(PreparedPmemDevice {
            id: "vfs_slab".to_owned(),
            relative_path: slab_rel.clone(),
            host_path: slab_path.clone(),
            read_only: true,
        });
        out.vfs_pmem_slab = Some(PreparedVfsPmemSlab {
            device_id: "vfs_slab".to_owned(),
            guest_device,
            relative_path: slab_rel,
            host_path: slab_path,
            owner_trust_domain,
            slot_size_bytes,
            slot_count,
        });
    }

    Ok(out)
}

fn write_secret_file_0400(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes)
        .map_err(|err| format!("failed to write staged secret {}: {err}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o400)).map_err(|err| {
            format!(
                "failed to chmod 0400 staged secret {}: {err}",
                path.display()
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mabox_control::MountSpec;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = env::temp_dir().join(format!("mabox-{tag}-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[cfg(unix)]
    fn write_mock_mke2fs_script(dir: &Path) -> PathBuf {
        // Records staged directory file listing into the output `.ext4` image
        // so tests can inspect exact packed contents & `hide_paths` filtering
        // without requiring host `e2fsprogs`.
        let script = dir.join("mock-mke2fs.sh");
        let body = r#"#!/bin/sh
set -eu
src_dir=""
out_img=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -d) src_dir="$2"; shift 2 ;;
    -t|-b|-L|-O) shift 2 ;;
    -F|-q) shift 1 ;;
    *) out_img="$1"; shift 1 ;;
  esac
done
{
  echo "MOCK_EXT4"
  if [ -n "$src_dir" ] && [ -d "$src_dir" ]; then
    (cd "$src_dir" && find . -type f | sort | while read -r f; do
      printf "FILE:%s=%s\n" "$f" "$(cat "$f")"
    done)
  fi
} > "$out_img"
"#;
        crate::test_script_util::write_executable_test_script(&script, body);
        script
    }

    #[test]
    fn expand_ext4_disk_image_grows_sparsely_and_never_shrinks() {
        let dir = temp_test_dir("disk-expand");
        let img = dir.join("rootfs.ext4");
        fs::write(&img, vec![0_u8; 4096]).expect("write stub image");

        let report = expand_ext4_disk_image(&img, 128).expect("expand to 128 MiB");
        assert_eq!(report.previous_bytes, 4096);
        assert_eq!(report.final_bytes, 128 * MIB);
        assert_eq!(fs::metadata(&img).expect("meta").len(), 128 * MIB);

        // Requesting a smaller size must be a no-op (never shrink).
        let no_shrink = expand_ext4_disk_image(&img, 64).expect("no shrink");
        assert_eq!(no_shrink.previous_bytes, 128 * MIB);
        assert_eq!(no_shrink.final_bytes, 128 * MIB);
        assert!(!no_shrink.needs_online_grow);
        assert!(!no_shrink.resized_offline);

        // Out-of-bounds size fails closed.
        assert!(expand_ext4_disk_image(&img, 16).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn encode_guest_mount_boot_args_formats_and_validates_paths() {
        let args = encode_guest_mount_boot_args(
            &[
                GuestMountDirective::Tmpfs {
                    mount_path: "/scratch".into(),
                    read_only: false,
                },
                GuestMountDirective::Blk {
                    device: "/dev/vdb".into(),
                    mount_path: "/workspace".into(),
                    mode: BlkGuestMountMode::Ephemeral,
                },
                GuestMountDirective::Blk {
                    device: "/dev/vdc".into(),
                    mount_path: "/data".into(),
                    mode: BlkGuestMountMode::ReadWrite,
                },
                GuestMountDirective::VaultBind {
                    source_path: "/run/mabox-vaults/s0".into(),
                    target_path: "/run/secrets/api-key".into(),
                },
            ],
            true,
        )
        .expect("encode directives");
        assert_eq!(
            args,
            "mabox.grow_root=1 mabox.mount=tmpfs:/scratch:rw mabox.mount=blk:/dev/vdb:/workspace:ephemeral mabox.mount=blk:/dev/vdc:/data:rw mabox.vault=/run/mabox-vaults/s0:/run/secrets/api-key"
        );
        assert_eq!(
            append_boot_args("console=ttyS0 root=/dev/vda rw", &args),
            format!("console=ttyS0 root=/dev/vda rw {args}")
        );

        // Reject colon or whitespace injection in mount_path.
        assert!(
            encode_guest_mount_boot_args(
                &[GuestMountDirective::Tmpfs {
                    mount_path: "/bad path".into(),
                    read_only: false,
                }],
                false
            )
            .is_err()
        );
        assert!(
            encode_guest_mount_boot_args(
                &[GuestMountDirective::Tmpfs {
                    mount_path: "/bad:path".into(),
                    read_only: false,
                }],
                false
            )
            .is_err()
        );
        assert_eq!(virtio_blk_device_name(0).expect("vdb"), "/dev/vdb");
        assert_eq!(virtio_blk_device_name(24).expect("vdz"), "/dev/vdz");
        assert_eq!(virtio_blk_device_name(25).expect("vdaa"), "/dev/vdaa");
    }

    #[cfg(unix)]
    #[test]
    fn prepare_firecracker_mounts_handles_memory_shadow_and_builtin_vaults() {
        let dir = temp_test_dir("fc-mounts");
        let storage = LayerStore::new(dir.join("storage"));
        let sandbox_dir = dir.join("sb-1");
        fs::create_dir_all(&sandbox_dir).expect("sandbox dir");

        let mock_mke2fs = write_mock_mke2fs_script(&dir);
        let opts = PrepareMountsOptions {
            mke2fs_bin: Some(mock_mke2fs),
            ..PrepareMountsOptions::default()
        };

        // Shadow source directory with `.env` that must be hidden.
        let src_repo = dir.join("repo");
        fs::create_dir_all(src_repo.join("src")).expect("src dir");
        fs::write(src_repo.join("src/app.py"), "print('hi')").expect("app.py");
        fs::write(src_repo.join(".env"), "TOP_SECRET=nope").expect(".env");

        // Secret file for `file://` built-in vault.
        let host_secret = dir.join("host-secret.txt");
        fs::write(&host_secret, "file-secret-value").expect("host secret");

        let mut secret_overrides = BTreeMap::new();
        secret_overrides.insert("override-key".to_owned(), "override-secret".to_owned());

        let policy = SandboxPolicy {
            mounts: vec![
                MountSpec {
                    name: "scratch".into(),
                    kind: MountKind::Memory,
                    mount_path: "/scratch".into(),
                    ..MountSpec::default()
                },
                MountSpec {
                    name: "repo".into(),
                    kind: MountKind::Shadow,
                    source: src_repo.display().to_string(),
                    mount_path: "/workspace".into(),
                    write_mode: MountWriteMode::Ephemeral,
                    hide_paths: vec![".env".into()],
                    ..MountSpec::default()
                },
            ],
            vaults: vec![
                VaultRef {
                    name: "file-sec".into(),
                    secret_ref: format!("file://{}", host_secret.display()),
                    mount_path: "/run/secrets/file-sec".into(),
                    read_only: true,
                },
                VaultRef {
                    name: "override-key".into(),
                    secret_ref: "gcp://projects/p/secrets/override-key".into(),
                    mount_path: "/run/secrets/override-key".into(),
                    read_only: true,
                },
            ],
            ..SandboxPolicy::default()
        };

        let prepared =
            prepare_firecracker_mounts(&storage, &sandbox_dir, &policy, &secret_overrides, &opts)
                .expect("prepare mounts");
        assert!(!prepared.needs_external_mount_hook);
        assert!(!prepared.needs_external_vault_hook);
        assert_eq!(prepared.drives.len(), 2);
        assert_eq!(prepared.drives[0].relative_path, "mounts/shadow_1.ext4");
        assert!(prepared.drives[0].is_read_only);
        assert!(prepared.drives[0].is_ephemeral);
        assert_eq!(prepared.drives[1].relative_path, "mounts/vaults.ext4");
        assert!(prepared.drives[1].is_read_only);
        assert!(!prepared.drives[1].is_ephemeral);

        // Shadow image contains `src/app.py` and excludes `.env`.
        let shadow_img = fs::read_to_string(&prepared.drives[0].host_path).expect("shadow img");
        assert!(shadow_img.contains("FILE:./src/app.py=print('hi')"));
        assert!(!shadow_img.contains(".env"));
        assert!(!shadow_img.contains("TOP_SECRET"));

        // Built-in vault image contains both secrets and no staging dir lingers.
        let vault_img = fs::read_to_string(&prepared.drives[1].host_path).expect("vault img");
        assert!(vault_img.contains("file-secret-value"));
        assert!(vault_img.contains("override-secret"));

        // HostPath & unknown vault:// still require external hooks (fail closed).
        let sandbox_dir_2 = dir.join("sb-2");
        fs::create_dir_all(&sandbox_dir_2).expect("sandbox dir 2");
        let external_policy = SandboxPolicy {
            mounts: vec![MountSpec {
                name: "host".into(),
                kind: MountKind::HostPath,
                source: "/tmp".into(),
                mount_path: "/host".into(),
                ..MountSpec::default()
            }],
            vaults: vec![VaultRef {
                name: "ext".into(),
                secret_ref: "vault://secret/data/prod".into(),
                mount_path: "/run/secrets/ext".into(),
                read_only: true,
            }],
            ..SandboxPolicy::default()
        };
        let prepared_ext = prepare_firecracker_mounts(
            &storage,
            &sandbox_dir_2,
            &external_policy,
            &BTreeMap::new(),
            &opts,
        )
        .expect("external policy flags hooks");
        assert!(prepared_ext.needs_external_mount_hook);
        assert!(prepared_ext.needs_external_vault_hook);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn firecracker_prepares_vfs_mounts_and_encodes_vsock_boot_directives() {
        let dir = temp_test_dir("fc-vfs-mounts");
        let storage = LayerStore::new(dir.join("storage"));
        let policy = SandboxPolicy {
            mounts: vec![
                mabox_control::MountSpec {
                    name: "oss-data".to_owned(),
                    kind: MountKind::ObjectStore,
                    source: String::new(),
                    mount_path: "/mnt/data".to_owned(),
                    read_only: false,
                    write_mode: MountWriteMode::ReadOnly,
                    hide_paths: Vec::new(),
                    object_store: Some(mabox_control::ObjectStoreMountConfig {
                        endpoint: "https://oss-cn-hangzhou.aliyuncs.com".to_owned(),
                        bucket: "datasets".to_owned(),
                        ..mabox_control::ObjectStoreMountConfig::default()
                    }),
                    oci_image: None,
                    virtual_fs: None,
                    volume: None,
                },
                mabox_control::MountSpec {
                    name: "skills".to_owned(),
                    kind: MountKind::OciImage,
                    source: String::new(),
                    mount_path: "/mnt/skills".to_owned(),
                    read_only: false,
                    write_mode: MountWriteMode::ReadWrite,
                    hide_paths: Vec::new(),
                    object_store: None,
                    oci_image: Some(mabox_control::OciImageMountConfig {
                        image_ref: "ghcr.io/openma-ai/skills:v1".to_owned(),
                        ephemeral_cow: true,
                        ..mabox_control::OciImageMountConfig::default()
                    }),
                    virtual_fs: None,
                    volume: None,
                },
            ],
            ..SandboxPolicy::default()
        };

        let prepared = prepare_firecracker_mounts(
            &storage,
            &dir.join("sb"),
            &policy,
            &BTreeMap::new(),
            &PrepareMountsOptions::default(),
        )
        .expect("prepare firecracker VFS mounts");
        assert_eq!(prepared.drives.len(), 0);
        assert_eq!(prepared.vfs_mounts.len(), 2);
        assert_eq!(prepared.vfs_mounts[0].mount_id, 1);
        assert!(prepared.vfs_mounts[0].read_only);
        assert_eq!(prepared.vfs_mounts[1].mount_id, 2);
        assert!(!prepared.vfs_mounts[1].read_only);

        let cmdline =
            encode_guest_mount_boot_args(&prepared.directives, false).expect("encode boot args");
        assert_eq!(
            cmdline,
            "mabox.mount=vfs:1:/mnt/data:ro mabox.mount=vfs:2:/mnt/skills:rw"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn firecracker_prepares_cas_and_oci_harness_mounts_with_ro_bind_overrides() {
        let dir = temp_test_dir("fc-harness-mounts");
        let storage = LayerStore::new(dir.join("storage"));
        let blob_meta = storage
            .put_bytes(b"synthetic-harness-ext4-image")
            .expect("put harness blob");
        let cas_ref = format!("cas://{}", blob_meta.digest);

        let cas_policy = SandboxPolicy {
            harness: Some("codex@0.48.0".to_owned()),
            resolved_harness: Some(mabox_control::ResolvedHarnessSpec {
                harness_ref: "codex@0.48.0".to_owned(),
                artifact_ref: cas_ref,
                mount_path: mabox_control::DEFAULT_HARNESS_MOUNT_PATH.to_owned(),
                bin_rel_path: mabox_control::DEFAULT_HARNESS_BIN_REL_PATH.to_owned(),
                override_paths: vec!["/usr/local/bin/codex".to_owned()],
                env_defaults: BTreeMap::new(),
                acp_command: vec!["codex-acp".to_owned()],
            }),
            ..SandboxPolicy::default()
        };
        let cas_prepared = prepare_firecracker_mounts(
            &storage,
            &dir.join("sb-cas"),
            &cas_policy,
            &BTreeMap::new(),
            &PrepareMountsOptions::default(),
        )
        .expect("prepare cas harness");
        assert_eq!(cas_prepared.drives.len(), 1);
        assert_eq!(cas_prepared.drives[0].drive_id, "harness");
        assert!(cas_prepared.drives[0].is_read_only);
        assert!(!cas_prepared.drives[0].is_ephemeral);
        assert_eq!(cas_prepared.drives[0].relative_path, "mounts/harness.ext4");
        assert!(cas_prepared.drives[0].host_path.is_file());
        let cas_cmdline = encode_guest_mount_boot_args(&cas_prepared.directives, false)
            .expect("encode cas harness boot args");
        assert_eq!(
            cas_cmdline,
            "mabox.mount=blk:/dev/vdb:/.mabox/harness:ro mabox.bind=/.mabox/harness/bin/codex:/usr/local/bin/codex"
        );

        let oci_policy = SandboxPolicy {
            harness: Some("opencode@1.2.0".to_owned()),
            resolved_harness: Some(mabox_control::ResolvedHarnessSpec {
                harness_ref: "opencode@1.2.0".to_owned(),
                artifact_ref: "oci://ghcr.io/openma-ai/harness-opencode:1.2.0".to_owned(),
                mount_path: mabox_control::DEFAULT_HARNESS_MOUNT_PATH.to_owned(),
                bin_rel_path: mabox_control::DEFAULT_HARNESS_BIN_REL_PATH.to_owned(),
                override_paths: vec!["/usr/local/bin/opencode".to_owned()],
                env_defaults: BTreeMap::new(),
                acp_command: vec!["opencode".to_owned(), "acp".to_owned()],
            }),
            ..SandboxPolicy::default()
        };
        let oci_prepared = prepare_firecracker_mounts(
            &storage,
            &dir.join("sb-oci"),
            &oci_policy,
            &BTreeMap::new(),
            &PrepareMountsOptions::default(),
        )
        .expect("prepare oci harness");
        assert_eq!(oci_prepared.drives.len(), 0);
        assert_eq!(oci_prepared.vfs_mounts.len(), 1);
        assert_eq!(oci_prepared.vfs_mounts[0].mount_name, "harness");
        assert!(oci_prepared.vfs_mounts[0].read_only);
        let oci_cmdline = encode_guest_mount_boot_args(&oci_prepared.directives, false)
            .expect("encode oci harness boot args");
        assert_eq!(
            oci_cmdline,
            "mabox.mount=vfs:1:/.mabox/harness:ro mabox.bind=/.mabox/harness/bin/opencode:/usr/local/bin/opencode"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn prepare_firecracker_mounts_resolves_external_vault_gcp_aws_sm_and_enforces_tenant_isolation()
    {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        use crate::secret_resolver::{SecretBytes, SecretResolver, SecretResolverConfig};

        fn spawn_one_shot_json_server(
            expected_requests: usize,
            handler: impl Fn(&str) -> (u16, String) + Send + 'static,
        ) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
            let addr = listener.local_addr().expect("local addr");
            let handle = thread::spawn(move || {
                for _ in 0..expected_requests {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    let mut buf = [0_u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let (status, body) = handler(&raw);
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
            });
            (addr, handle)
        }

        let (vault_addr, vault_srv) = spawn_one_shot_json_server(1, |_| {
            (
                200,
                serde_json::json!({
                    "data": {
                        "data": { "token": "from-vault-native" },
                        "metadata": { "version": 1, "destroyed": false, "deletion_time": "" }
                    }
                })
                .to_string(),
            )
        });
        let gcp_b64 = mabox_oci::base64_encode(b"from-gcp-native");
        let (gcp_addr, gcp_srv) = spawn_one_shot_json_server(1, move |_| {
            (
                200,
                serde_json::json!({ "payload": { "data": gcp_b64 } }).to_string(),
            )
        });
        let (aws_addr, aws_srv) = spawn_one_shot_json_server(1, |_| {
            (
                200,
                serde_json::json!({ "SecretString": r#"{"key":"from-aws-sm-native"}"# })
                    .to_string(),
            )
        });

        let cfg = SecretResolverConfig {
            vault_addr: Some(format!("http://{vault_addr}")),
            vault_token: Some(SecretBytes::from_string("hvs.vault-tok".to_owned())),
            gcp_secret_api_base: format!("http://{gcp_addr}"),
            gcp_secret_api_base_explicit: true,
            gcp_secret_token: Some(SecretBytes::from_string("ya29.gcp-tok".to_owned())),
            aws_sm_endpoint: Some(format!("http://{aws_addr}")),
            aws_region: Some("us-east-1".to_owned()),
            aws_access_key_id: Some("AKIAEXAMPLE".to_owned()),
            aws_secret_access_key: Some(SecretBytes::from_string("SECRETEXAMPLE".to_owned())),
            ..SecretResolverConfig::default()
        };
        let resolver = SecretResolver::new(cfg);

        let dir = temp_test_dir("fc-ext-vaults");
        let storage = LayerStore::new(dir.join("storage"));
        let sandbox_dir = dir.join("sb-ext");
        fs::create_dir_all(&sandbox_dir).expect("sandbox dir");
        let opts = PrepareMountsOptions {
            mke2fs_bin: Some(write_mock_mke2fs_script(&dir)),
            ..PrepareMountsOptions::default()
        };

        let mut policy = SandboxPolicy {
            vaults: vec![
                VaultRef {
                    name: "v1".into(),
                    secret_ref: "vault://secret/tenant-a/db#token".into(),
                    mount_path: "/run/secrets/v1".into(),
                    read_only: true,
                },
                VaultRef {
                    name: "g1".into(),
                    secret_ref: "gcp://proj-x/tenant-a-api@latest".into(),
                    mount_path: "/run/secrets/g1".into(),
                    read_only: true,
                },
                VaultRef {
                    name: "a1".into(),
                    secret_ref: "aws-sm://tenant-a/app#key".into(),
                    mount_path: "/run/secrets/a1".into(),
                    read_only: true,
                },
            ],
            ..SandboxPolicy::default()
        };
        policy
            .labels
            .insert("mabox.tenant".to_owned(), "tenant-a".to_owned());

        let prepared = prepare_firecracker_mounts_with_resolver(
            &storage,
            &sandbox_dir,
            &policy,
            &BTreeMap::new(),
            &opts,
            &resolver,
            Some("tenant-a"),
        )
        .expect("native external vault resolution must succeed");
        assert!(!prepared.needs_external_vault_hook);
        assert_eq!(prepared.drives.len(), 1);
        let vault_img = fs::read_to_string(&prepared.drives[0].host_path).expect("vault img");
        assert!(vault_img.contains("from-vault-native"));
        assert!(vault_img.contains("from-gcp-native"));
        assert!(vault_img.contains("from-aws-sm-native"));

        // Cross-tenant VaultRef MUST fail closed (never defer to hook!).
        let cross_tenant_policy = SandboxPolicy {
            vaults: vec![VaultRef {
                name: "cross".into(),
                secret_ref: "vault://secret/tenant-b/db#token".into(),
                mount_path: "/run/secrets/cross".into(),
                read_only: true,
            }],
            ..SandboxPolicy::default()
        };
        let err = prepare_firecracker_mounts_with_resolver(
            &storage,
            &dir.join("sb-cross"),
            &cross_tenant_policy,
            &BTreeMap::new(),
            &opts,
            &resolver,
            Some("tenant-a"),
        )
        .unwrap_err();
        assert!(err.contains("tenant secret isolation violation"));

        vault_srv.join().expect("vault srv");
        gcp_srv.join().expect("gcp srv");
        aws_srv.join().expect("aws srv");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn firecracker_prepares_persistent_rwo_volume_preserves_bytes_on_reattach_and_fails_closed_on_shared_posix()
     {
        let dir = temp_test_dir("fc-volumes");
        let storage = LayerStore::new(dir.join("storage"));
        let volumes_root = dir.join("persistent-vols");
        let mock_mke2fs = dir.join("mock-vol-mke2fs.sh");
        crate::test_script_util::write_executable_test_script(
            &mock_mke2fs,
            "#!/bin/sh\nfor last; do :; done\nprintf 'FORMATTED_EXT4_MARKER' > \"$last\"\n",
        );

        let opts = PrepareMountsOptions {
            mke2fs_bin: Some(mock_mke2fs.clone()),
            volumes_root: Some(volumes_root.clone()),
            ..PrepareMountsOptions::default()
        };

        let mut policy = SandboxPolicy {
            mounts: vec![MountSpec {
                name: "vol-0".into(),
                kind: MountKind::Volume,
                source: "bench-vol-1".into(),
                mount_path: "/mnt/bench-volume".into(),
                read_only: false,
                write_mode: MountWriteMode::ReadWrite,
                volume: Some(mabox_control::VolumeMountConfig {
                    volume_id: "bench-vol-1".into(),
                    driver: VolumeDriverKind::BlockUblk,
                    size_mib: 64,
                    epoch: 0,
                    durable_lsn: 0,
                    shared_posix: None,
                    forked_from: None,
                }),
                ..MountSpec::default()
            }],
            ..SandboxPolicy::default()
        };
        policy
            .labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());

        // Sandbox A formats & links the persistent volume with rwsync (never barrier=0).
        let sb_a_dir = dir.join("sb-a");
        fs::create_dir_all(&sb_a_dir).expect("sb-a dir");
        let prep_a =
            prepare_firecracker_mounts(&storage, &sb_a_dir, &policy, &BTreeMap::new(), &opts)
                .expect("prepare volume for sandbox A");
        assert_eq!(prep_a.drives.len(), 1);
        assert_eq!(prep_a.drives[0].drive_id, "vol_0");
        assert_eq!(prep_a.drives[0].relative_path, "mounts/volume_0.img");
        assert!(!prep_a.drives[0].is_read_only);
        assert!(!prep_a.drives[0].is_ephemeral);
        assert!(prep_a.drives[0].is_persistent_volume);
        let cmdline_a =
            encode_guest_mount_boot_args(&prep_a.directives, false).expect("encode boot args");
        assert_eq!(
            cmdline_a,
            "mabox.mount=blk:/dev/vdb:/mnt/bench-volume:rwsync"
        );
        let backing_vol = volumes_root.join("acme").join("bench-vol-1.img");
        assert!(backing_vol.is_file());
        assert_eq!(
            fs::read_to_string(&backing_vol).expect("initial formatted bytes"),
            "FORMATTED_EXT4_MARKER"
        );

        // Simulate Sandbox A writing durable payload through the sandbox link,
        // then destroying Sandbox A's entire sandbox directory.
        let sb_a_link = sb_a_dir.join("mounts/volume_0.img");
        fs::write(&sb_a_link, "PERSISTED_BY_SANDBOX_A").expect("write through link");
        fs::remove_dir_all(&sb_a_dir).expect("destroy sandbox A dir");

        // Backing volume must survive Sandbox A teardown untouched.
        assert_eq!(
            fs::read_to_string(&backing_vol).expect("backing volume after destroy"),
            "PERSISTED_BY_SANDBOX_A"
        );

        // Sandbox B reattaches the same volume: must NOT reformat or truncate!
        let reattach_dir = dir.join("sb-b");
        fs::create_dir_all(&reattach_dir).expect("sb-b dir");
        let prep_reattach =
            prepare_firecracker_mounts(&storage, &reattach_dir, &policy, &BTreeMap::new(), &opts)
                .expect("reattach volume on sandbox B");
        assert_eq!(
            fs::read_to_string(reattach_dir.join(&prep_reattach.drives[0].relative_path))
                .expect("read reattached volume in sandbox B"),
            "PERSISTED_BY_SANDBOX_A"
        );

        // Co-located SharedPosix (endpoint == None, #144) prepares a coherent
        // FUSE-over-vsock VFS mount; external endpoint (#147) still fails closed.
        let mut shared_policy = policy.clone();
        shared_policy.mounts[0].volume = Some(mabox_control::VolumeMountConfig {
            volume_id: "shared-vol-1".into(),
            driver: VolumeDriverKind::SharedPosix,
            size_mib: 64,
            epoch: 2,
            durable_lsn: 0,
            shared_posix: Some(mabox_control::SharedPosixVolumeConfig::default()),
            forked_from: None,
        });
        let prep_shared = prepare_firecracker_mounts(
            &storage,
            &dir.join("sb-shared"),
            &shared_policy,
            &BTreeMap::new(),
            &opts,
        )
        .expect("co-located SharedPosix prepares FUSE-over-vsock mount");
        assert_eq!(prep_shared.vfs_mounts.len(), 1);
        assert_eq!(
            prep_shared.vfs_mounts[0]
                .shared_posix
                .as_ref()
                .map(|sp| (sp.volume_id.as_str(), sp.epoch)),
            Some(("shared-vol-1", 2))
        );
        assert_eq!(
            prep_shared.directives,
            vec![GuestMountDirective::Vfs {
                mount_id: 1,
                mount_path: "/mnt/bench-volume".to_owned(),
                read_only: false,
            }]
        );

        // External SharedPosix endpoint (#147) fails closed until external bridge exists.
        shared_policy.mounts[0].volume = Some(mabox_control::VolumeMountConfig {
            volume_id: "shared-ext-1".into(),
            driver: VolumeDriverKind::SharedPosix,
            size_mib: 64,
            epoch: 0,
            durable_lsn: 0,
            shared_posix: Some(mabox_control::SharedPosixVolumeConfig {
                endpoint: Some("unix:///run/external-posix.sock".to_owned()),
                ..mabox_control::SharedPosixVolumeConfig::default()
            }),
            forked_from: None,
        });
        let err = prepare_firecracker_mounts(
            &storage,
            &dir.join("sb-shared-ext"),
            &shared_policy,
            &BTreeMap::new(),
            &opts,
        )
        .unwrap_err();
        assert!(err.contains("SharedPosix"));

        // Explicit backing image deletion removes the volume file cleanly and is idempotent.
        assert!(
            remove_persistent_volume_image(&storage, Some(&volumes_root), "acme", "bench-vol-1")
                .expect("remove volume image")
        );
        assert!(!backing_vol.exists());
        assert!(
            !remove_persistent_volume_image(&storage, Some(&volumes_root), "acme", "bench-vol-1")
                .expect("idempotent second remove")
        );

        // Auto-promote to XFS when kernel supports XFS and size >= 300 MiB, with
        // clean fallback to ext4 if mkfs.xfs fails or kernel lacks XFS.
        let fake_xfs_kernel = dir.join("vmlinux-xfs");
        fs::write(&fake_xfs_kernel, b"\x7fELF...xfs_fs_type...").expect("write fake xfs kernel");
        assert!(kernel_image_supports_xfs(&fake_xfs_kernel));
        let fake_min_kernel = dir.join("vmlinux-min");
        fs::write(&fake_min_kernel, b"\x7fELF...ext4_only...").expect("write fake min kernel");
        assert!(!kernel_image_supports_xfs(&fake_min_kernel));

        let mock_mkfs_xfs = dir.join("mock-mkfs-xfs.sh");
        crate::test_script_util::write_executable_test_script(
            &mock_mkfs_xfs,
            "#!/bin/sh\nfor last; do :; done\nprintf 'XFSB_FORMATTED_MARKER' > \"$last\"\n",
        );

        let mut xfs_policy = policy.clone();
        xfs_policy.mounts[0].volume = Some(mabox_control::VolumeMountConfig {
            volume_id: "xfs-vol-1".into(),
            driver: VolumeDriverKind::BlockUblk,
            size_mib: 512,
            epoch: 0,
            durable_lsn: 0,
            shared_posix: None,
            forked_from: None,
        });
        let xfs_opts = PrepareMountsOptions {
            mke2fs_bin: Some(mock_mke2fs.clone()),
            mkfs_xfs_bin: Some(mock_mkfs_xfs),
            volumes_root: Some(volumes_root.clone()),
            kernel_supports_xfs: true,
            ..PrepareMountsOptions::default()
        };
        let sb_xfs_dir = dir.join("sb-xfs");
        fs::create_dir_all(&sb_xfs_dir).expect("sb-xfs dir");
        let prep_xfs = prepare_firecracker_mounts(
            &storage,
            &sb_xfs_dir,
            &xfs_policy,
            &BTreeMap::new(),
            &xfs_opts,
        )
        .expect("prepare xfs volume");
        assert!(prep_xfs.drives[0].is_persistent_volume);
        let xfs_backing = volumes_root.join("acme").join("xfs-vol-1.img");
        assert_eq!(
            fs::read_to_string(&xfs_backing).expect("xfs backing bytes"),
            "XFSB_FORMATTED_MARKER"
        );

        // Failing mkfs.xfs falls back cleanly to mke2fs ext4.
        let failing_mkfs_xfs = dir.join("mock-failing-xfs.sh");
        crate::test_script_util::write_executable_test_script(
            &failing_mkfs_xfs,
            "#!/bin/sh\nexit 1\n",
        );
        let mut fallback_policy = xfs_policy.clone();
        fallback_policy.mounts[0].volume = Some(mabox_control::VolumeMountConfig {
            volume_id: "xfs-fallback-1".into(),
            driver: VolumeDriverKind::BlockUblk,
            size_mib: 512,
            epoch: 0,
            durable_lsn: 0,
            shared_posix: None,
            forked_from: None,
        });
        let fallback_opts = PrepareMountsOptions {
            mke2fs_bin: Some(mock_mke2fs),
            mkfs_xfs_bin: Some(failing_mkfs_xfs),
            volumes_root: Some(volumes_root.clone()),
            kernel_supports_xfs: true,
            ..PrepareMountsOptions::default()
        };
        let sb_fb_dir = dir.join("sb-fb");
        fs::create_dir_all(&sb_fb_dir).expect("sb-fb dir");
        prepare_firecracker_mounts(
            &storage,
            &sb_fb_dir,
            &fallback_policy,
            &BTreeMap::new(),
            &fallback_opts,
        )
        .expect("fallback to ext4 when mkfs.xfs fails");
        assert_eq!(
            fs::read_to_string(volumes_root.join("acme").join("xfs-fallback-1.img"))
                .expect("fallback ext4 bytes"),
            "FORMATTED_EXT4_MARKER"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn firecracker_auto_promotes_route_a_immutable_mounts_and_route_b_vfs_slab_when_pmem_enabled() {
        let dir = temp_test_dir("fc-pmem-route-ab");
        let storage = LayerStore::new(dir.join("storage"));
        let ro_blob = storage
            .put_bytes(b"synthetic-ro-parquet-ext4")
            .expect("put ro blob");
        let eph_blob = storage
            .put_bytes(b"synthetic-ephemeral-lower-ext4")
            .expect("put eph blob");
        let mutable_blob = storage
            .put_bytes(b"synthetic-rw-ext4")
            .expect("put rw blob");
        let harness_blob = storage
            .put_bytes(b"synthetic-harness-ext4")
            .expect("put harness blob");

        let mut policy = SandboxPolicy {
            mounts: vec![
                MountSpec {
                    name: "worm-parquet".to_owned(),
                    kind: MountKind::Shadow,
                    source: format!("cas://{}", ro_blob.digest),
                    mount_path: "/data/worm".to_owned(),
                    read_only: true,
                    write_mode: MountWriteMode::ReadOnly,
                    ..MountSpec::default()
                },
                MountSpec {
                    name: "ephemeral-repo".to_owned(),
                    kind: MountKind::Shadow,
                    source: format!("cas://{}", eph_blob.digest),
                    mount_path: "/workspace".to_owned(),
                    read_only: false,
                    write_mode: MountWriteMode::Ephemeral,
                    ..MountSpec::default()
                },
                MountSpec {
                    name: "mutable-db".to_owned(),
                    kind: MountKind::Shadow,
                    source: format!("cas://{}", mutable_blob.digest),
                    mount_path: "/var/lib/db".to_owned(),
                    read_only: false,
                    write_mode: MountWriteMode::ReadWrite,
                    ..MountSpec::default()
                },
                MountSpec {
                    name: "oss-lake".to_owned(),
                    kind: MountKind::ObjectStore,
                    source: String::new(),
                    mount_path: "/mnt/lake".to_owned(),
                    read_only: true,
                    write_mode: MountWriteMode::ReadOnly,
                    object_store: Some(mabox_control::ObjectStoreMountConfig {
                        endpoint: "https://s3.us-east-1.amazonaws.com".to_owned(),
                        bucket: "olap-lake".to_owned(),
                        ..mabox_control::ObjectStoreMountConfig::default()
                    }),
                    ..MountSpec::default()
                },
            ],
            harness: Some("duck@0.1.0".to_owned()),
            resolved_harness: Some(mabox_control::ResolvedHarnessSpec {
                harness_ref: "duck@0.1.0".to_owned(),
                artifact_ref: format!("cas://{}", harness_blob.digest),
                mount_path: mabox_control::DEFAULT_HARNESS_MOUNT_PATH.to_owned(),
                bin_rel_path: mabox_control::DEFAULT_HARNESS_BIN_REL_PATH.to_owned(),
                override_paths: vec!["/usr/local/bin/duck".to_owned()],
                env_defaults: BTreeMap::new(),
                acp_command: vec!["duck".to_owned()],
            }),
            ..SandboxPolicy::default()
        };
        policy
            .labels
            .insert("mabox.tenant".to_owned(), "tenant-olap".to_owned());

        let pmem_opts = PrepareMountsOptions {
            enable_pmem_dax: true,
            shared_pmem_cache_dir: Some(dir.join("pmem-cache")),
            ..PrepareMountsOptions::default()
        };
        let prepared = prepare_firecracker_mounts(
            &storage,
            &dir.join("sb-pmem"),
            &policy,
            &BTreeMap::new(),
            &pmem_opts,
        )
        .expect("prepare route A+B mounts");

        // Mutable ReadWrite shadow MUST remain on virtio-blk (/dev/vdb), NEVER promoted to ro pmem!
        assert_eq!(prepared.drives.len(), 1);
        assert_eq!(prepared.drives[0].drive_id, "shadow_2");
        assert!(!prepared.drives[0].is_read_only);

        // Route A (shadow_0 ro, shadow_1 ephemeral, harness ro) + Route B (vfs_slab) = 4 pmem devices!
        assert_eq!(prepared.pmem_devices.len(), 4);
        assert_eq!(prepared.pmem_devices[0].id, "shadow_0");
        assert_eq!(prepared.pmem_devices[1].id, "shadow_1");
        assert_eq!(prepared.pmem_devices[2].id, "harness");
        assert_eq!(prepared.pmem_devices[3].id, "vfs_slab");
        for pmem in &prepared.pmem_devices {
            assert!(pmem.read_only, "all pmem devices must be read_only");
            let len = fs::metadata(&pmem.host_path).expect("pmem stat").len();
            assert!(
                len >= PMEM_ALIGNMENT_BYTES && len.is_multiple_of(PMEM_ALIGNMENT_BYTES),
                "pmem {} length {len} must be 2 MiB aligned",
                pmem.id
            );
        }

        // Route B VFS Chunk Slab metadata binds strictly to tenant-olap at /dev/pmem3.
        let slab = prepared
            .vfs_pmem_slab
            .as_ref()
            .expect("vfs_pmem_slab must be created when vfs_mounts non-empty");
        assert_eq!(slab.device_id, "vfs_slab");
        assert_eq!(slab.guest_device, "/dev/pmem3");
        assert_eq!(slab.owner_trust_domain, "tenant-olap");
        assert_eq!(slab.slot_size_bytes, DEFAULT_PMEM_SLAB_SLOT_BYTES);
        assert_eq!(slab.slot_count, DEFAULT_PMEM_SLAB_SLOT_COUNT);
        assert_eq!(
            fs::metadata(&slab.host_path).expect("slab stat").len(),
            16 * MIB
        );

        // Kernel boot args emit pmem directives for Route A, blk for rw shadow, vfs for ObjectStore,
        // and NO PID-1 mount directive for raw /dev/pmem3 vfs_slab.
        let cmdline = encode_guest_mount_boot_args(&prepared.directives, false)
            .expect("encode route A+B boot args");
        assert_eq!(
            cmdline,
            "mabox.mount=pmem:/dev/pmem0:/data/worm:ro \
             mabox.mount=pmem:/dev/pmem1:/workspace:ephemeral \
             mabox.mount=blk:/dev/vdb:/var/lib/db:rw \
             mabox.mount=vfs:1:/mnt/lake:ro \
             mabox.mount=pmem:/dev/pmem2:/.mabox/harness:ro \
             mabox.bind=/.mabox/harness/bin/duck:/usr/local/bin/duck"
        );
        assert!(!cmdline.contains("/dev/pmem3"));

        // Legacy fallback (`enable_pmem_dax = false`) keeps 100% existing virtio-blk behavior.
        let legacy = prepare_firecracker_mounts(
            &storage,
            &dir.join("sb-legacy"),
            &policy,
            &BTreeMap::new(),
            &PrepareMountsOptions::default(),
        )
        .expect("prepare legacy mounts");
        assert_eq!(legacy.pmem_devices.len(), 0);
        assert!(legacy.vfs_pmem_slab.is_none());
        assert_eq!(legacy.drives.len(), 4);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn shared_pmem_cache_hardlinks_same_inode_within_trust_domain_and_isolates_across_tenants() {
        use std::os::unix::fs::MetadataExt;

        let dir = temp_test_dir("pmem-shared-inode");
        let storage = LayerStore::new(dir.join("storage"));
        let cache_dir = dir.join("pmem-cache");
        let cas_payload = vec![0x5a_u8; 32 * 1024]; // intentionally NOT 2 MiB aligned
        let cas_blob = storage
            .put_bytes(&cas_payload)
            .expect("put unaligned cas blob");
        let (_, orig_blob_path) = storage
            .ensure_blob_local(&cas_blob.digest)
            .expect("orig cas blob path");
        let orig_blob_len = fs::metadata(&orig_blob_path).expect("orig stat").len();
        let orig_blob_ino = fs::metadata(&orig_blob_path).expect("orig ino").ino();

        // Also test a local read-only ext4 file source.
        let local_ext4 = dir.join("shared-template.ext4");
        fs::write(&local_ext4, vec![0x3c_u8; 64 * 1024]).expect("write local ext4");

        let make_policy = |tenant: &str| {
            let mut p = SandboxPolicy {
                mounts: vec![
                    mabox_control::MountSpec {
                        name: "cas-ro".to_owned(),
                        kind: MountKind::Shadow,
                        source: format!("cas://{}", cas_blob.digest),
                        mount_path: "/data/cas".to_owned(),
                        read_only: true,
                        write_mode: MountWriteMode::ReadOnly,
                        ..mabox_control::MountSpec::default()
                    },
                    mabox_control::MountSpec {
                        name: "file-ephem".to_owned(),
                        kind: MountKind::Shadow,
                        source: local_ext4.to_string_lossy().into_owned(),
                        mount_path: "/data/local".to_owned(),
                        read_only: false,
                        write_mode: MountWriteMode::Ephemeral,
                        ..mabox_control::MountSpec::default()
                    },
                    mabox_control::MountSpec {
                        name: "cas-rw".to_owned(),
                        kind: MountKind::Shadow,
                        source: format!("cas://{}", cas_blob.digest),
                        mount_path: "/data/rw".to_owned(),
                        read_only: false,
                        write_mode: MountWriteMode::ReadWrite,
                        ..mabox_control::MountSpec::default()
                    },
                ],
                harness: Some("agent@1.0".to_owned()),
                resolved_harness: Some(mabox_control::ResolvedHarnessSpec {
                    harness_ref: "agent@1.0".to_owned(),
                    artifact_ref: format!("cas://{}", cas_blob.digest),
                    mount_path: mabox_control::DEFAULT_HARNESS_MOUNT_PATH.to_owned(),
                    bin_rel_path: mabox_control::DEFAULT_HARNESS_BIN_REL_PATH.to_owned(),
                    override_paths: Vec::new(),
                    env_defaults: BTreeMap::new(),
                    acp_command: vec!["agent".to_owned()],
                }),
                ..SandboxPolicy::default()
            };
            p.labels
                .insert("mabox.tenant".to_owned(), tenant.to_owned());
            p
        };

        let opts = PrepareMountsOptions {
            enable_pmem_dax: true,
            shared_pmem_cache_dir: Some(cache_dir.clone()),
            ..PrepareMountsOptions::default()
        };

        let first_dir = dir.join("sandboxes/alpha-1");
        let second_dir = dir.join("sandboxes/alpha-2");
        let other_tenant_dir = dir.join("sandboxes/beta-1");
        let first = prepare_firecracker_mounts(
            &storage,
            &first_dir,
            &make_policy("tenant-alpha"),
            &BTreeMap::new(),
            &opts,
        )
        .expect("alpha-1");
        let second = prepare_firecracker_mounts(
            &storage,
            &second_dir,
            &make_policy("tenant-alpha"),
            &BTreeMap::new(),
            &opts,
        )
        .expect("alpha-2");
        let other_tenant = prepare_firecracker_mounts(
            &storage,
            &other_tenant_dir,
            &make_policy("tenant-beta"),
            &BTreeMap::new(),
            &opts,
        )
        .expect("beta-1");

        // 1. Original CAS blob is NEVER mutated or padded in place.
        assert_eq!(
            fs::metadata(&orig_blob_path)
                .expect("orig stat after")
                .len(),
            orig_blob_len
        );
        assert_eq!(
            fs::metadata(&orig_blob_path).expect("orig ino after").ino(),
            orig_blob_ino
        );

        // 2. Same TrustDomain (`tenant-alpha`) shares the EXACT SAME host inode across
        //    sandboxes (and across CAS shadow + CAS harness referencing the same digest!).
        let first_cas_ino = fs::metadata(&first.pmem_devices[0].host_path)
            .unwrap()
            .ino();
        let second_cas_ino = fs::metadata(&second.pmem_devices[0].host_path)
            .unwrap()
            .ino();
        let first_harness_ino = fs::metadata(&first.pmem_devices[2].host_path)
            .unwrap()
            .ino();
        let second_harness_ino = fs::metadata(&second.pmem_devices[2].host_path)
            .unwrap()
            .ino();
        assert_eq!(
            first_cas_ino, second_cas_ino,
            "same-TD CAS shadows must share inode"
        );
        assert_eq!(
            first_cas_ino, first_harness_ino,
            "same-TD CAS harness with identical digest shares same inode"
        );
        assert_eq!(
            first_harness_ino, second_harness_ino,
            "same-TD harnesses must share inode"
        );
        assert_ne!(
            first_cas_ino, orig_blob_ino,
            "must never hardlink raw CAS blob"
        );

        let first_local_ino = fs::metadata(&first.pmem_devices[1].host_path)
            .unwrap()
            .ino();
        let second_local_ino = fs::metadata(&second.pmem_devices[1].host_path)
            .unwrap()
            .ino();
        assert_eq!(
            first_local_ino, second_local_ino,
            "same-TD local read-only/ephemeral ext4 files must share inode"
        );

        // 3. Cross-TrustDomain (`tenant-alpha` vs `tenant-beta`) MUST have distinct inodes
        //    (`INV-SEC9`: zero cross-tenant host page-cache sharing).
        let other_cas_ino = fs::metadata(&other_tenant.pmem_devices[0].host_path)
            .unwrap()
            .ino();
        let other_local_ino = fs::metadata(&other_tenant.pmem_devices[1].host_path)
            .unwrap()
            .ino();
        let other_harness_ino = fs::metadata(&other_tenant.pmem_devices[2].host_path)
            .unwrap()
            .ino();
        assert_ne!(
            first_cas_ino, other_cas_ino,
            "cross-TD CAS shadow MUST NOT share inode"
        );
        assert_ne!(
            first_local_ino, other_local_ino,
            "cross-TD local shadow MUST NOT share inode"
        );
        assert_ne!(
            first_harness_ino, other_harness_ino,
            "cross-TD harness MUST NOT share inode"
        );

        // 4. Writable `ReadWrite` shadow stays on virtio-blk with a private distinct inode.
        let first_rw_ino = fs::metadata(&first.drives[0].host_path).unwrap().ino();
        let second_rw_ino = fs::metadata(&second.drives[0].host_path).unwrap().ino();
        assert_ne!(
            first_rw_ino, second_rw_ino,
            "mutable rw shadow must have private inode"
        );
        assert_ne!(
            first_rw_ino, first_cas_ino,
            "mutable rw shadow must not alias ro cache"
        );

        // 5. Removing first sandbox directory cleans up cleanly and preserves second & cache.
        fs::remove_dir_all(&first_dir).expect("remove first dir with 0444 hardlinks");
        assert_eq!(
            fs::metadata(&second.pmem_devices[0].host_path)
                .unwrap()
                .ino(),
            second_cas_ino
        );
        assert_eq!(
            fs::metadata(&second.pmem_devices[0].host_path)
                .unwrap()
                .len(),
            PMEM_ALIGNMENT_BYTES
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn copy_dir_with_hide_paths_blocks_symlinks_into_hidden_or_outside_paths_and_copies_visible() {
        use std::os::unix::fs::symlink;

        let base =
            std::env::temp_dir().join(format!("mabox-shadow-symlink-hide-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src");
        let dst = base.join("dst");
        let outside = base.join("outside.txt");
        fs::create_dir_all(src.join("secrets")).expect("mkdir secrets");
        fs::create_dir_all(src.join("subdir")).expect("mkdir subdir");
        fs::write(src.join("visible.txt"), b"public-ok").expect("write visible");
        fs::write(src.join(".env"), b"TOP_SECRET=1").expect("write .env");
        fs::write(src.join("secrets/api.key"), b"key-secret").expect("write api.key");
        fs::write(&outside, b"host-file-secret").expect("write outside");

        symlink(src.join("visible.txt"), src.join("link_visible.txt")).expect("symlink visible");
        symlink(src.join(".env"), src.join("link_env.txt")).expect("symlink .env");
        symlink(src.join("secrets/api.key"), src.join("link_nested.txt")).expect("symlink nested");
        symlink(&outside, src.join("link_outside.txt")).expect("symlink outside");
        symlink(src.join("subdir"), src.join("link_dir")).expect("symlink dir");

        copy_dir_with_hide_paths(&src, &dst, &[".env".to_owned(), "secrets".to_owned()])
            .expect("copy dir with hide paths");

        assert_eq!(
            fs::read(dst.join("visible.txt")).expect("visible copied"),
            b"public-ok"
        );
        assert_eq!(
            fs::read(dst.join("link_visible.txt")).expect("visible symlink copied"),
            b"public-ok"
        );
        assert!(!dst.join(".env").exists(), "hidden .env must not be copied");
        assert!(
            !dst.join("secrets").exists(),
            "hidden secrets dir must not be copied"
        );
        assert!(
            !dst.join("link_env.txt").exists(),
            "symlink targeting hidden .env must be skipped"
        );
        assert!(
            !dst.join("link_nested.txt").exists(),
            "symlink targeting file inside hidden dir must be skipped"
        );
        assert!(
            !dst.join("link_outside.txt").exists(),
            "symlink escaping canonical_src must be skipped"
        );
        assert!(
            !dst.join("link_dir").exists(),
            "symlink targeting directory must be skipped"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn firecracker_package_cache_mounts_blk_ephemeral_pmem_dax_vfs_and_tenant_isolation() {
        use mabox_control::{
            PackageCacheEcosystem, PackageCacheScope, ResolvedPackageCacheLayer,
            build_package_cache_env,
        };
        use mabox_storage::format_cas_ref;

        let base = std::env::temp_dir().join(format!("mabox-fc-pkg-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let storage = LayerStore::open_local_fs(base.join("storage"));
        let sb_blk = base.join("sb-blk");
        let sb_pmem = base.join("sb-pmem");
        let sb_oci = base.join("sb-oci");
        let sb_cross = base.join("sb-cross");
        for d in [&sb_blk, &sb_pmem, &sb_oci, &sb_cross] {
            fs::create_dir_all(d).expect("mkdir sb");
        }

        // Fake verified ext4 blob (superblock magic 0xEF53 at offset 1080).
        let mut ext4_bytes = vec![0_u8; 4096];
        ext4_bytes[1080] = 0x53;
        ext4_bytes[1081] = 0xEF;
        let blob = storage.put_bytes(&ext4_bytes).expect("put ext4 cas");

        let pub_uv = ResolvedPackageCacheLayer {
            cache_ref: "python-uv@2026.12".to_owned(),
            ecosystem: PackageCacheEcosystem::Uv,
            scope: PackageCacheScope::PublicImmutable,
            artifact_ref: format_cas_ref(&blob.digest),
            sha256: Some(blob.digest.as_str().to_owned()),
            mount_path: "/.mabox/pkg-cache/uv".to_owned(),
            env_defaults: build_package_cache_env(
                PackageCacheEcosystem::Uv,
                "/.mabox/pkg-cache/uv",
                &BTreeMap::new(),
            ),
        };
        let priv_t1 = ResolvedPackageCacheLayer {
            cache_ref: "acme-cargo@1.0.0".to_owned(),
            ecosystem: PackageCacheEcosystem::Cargo,
            scope: PackageCacheScope::TenantPrivate {
                owner_tenant: "tenant-a".to_owned(),
            },
            artifact_ref: format_cas_ref(&blob.digest),
            sha256: Some(blob.digest.as_str().to_owned()),
            mount_path: "/.mabox/pkg-cache/cargo".to_owned(),
            env_defaults: build_package_cache_env(
                PackageCacheEcosystem::Cargo,
                "/.mabox/pkg-cache/cargo",
                &BTreeMap::new(),
            ),
        };

        // 1. virtio-blk path: read-only drive + BlkGuestMountMode::Ephemeral overlay.
        let mut pol = SandboxPolicy::default();
        pol.labels
            .insert("mabox.tenant".to_owned(), "tenant-a".to_owned());
        pol.resolved_package_caches = vec![pub_uv.clone(), priv_t1.clone()];
        let blk_out = prepare_firecracker_mounts(
            &storage,
            &sb_blk,
            &pol,
            &BTreeMap::new(),
            &PrepareMountsOptions::default(),
        )
        .expect("prepare blk package caches");
        assert_eq!(blk_out.drives.len(), 2);
        assert!(
            blk_out
                .drives
                .iter()
                .all(|d| d.is_read_only && d.is_ephemeral)
        );
        assert_eq!(blk_out.drives[0].drive_id, "pkg_cache_0");
        assert_eq!(blk_out.drives[1].drive_id, "pkg_cache_1");
        assert!(matches!(
            &blk_out.directives[0],
            GuestMountDirective::Blk {
                mount_path,
                mode: BlkGuestMountMode::Ephemeral,
                ..
            } if mount_path == "/.mabox/pkg-cache/uv"
        ));
        assert!(matches!(
            &blk_out.directives[1],
            GuestMountDirective::Blk {
                mount_path,
                mode: BlkGuestMountMode::Ephemeral,
                ..
            } if mount_path == "/.mabox/pkg-cache/cargo"
        ));

        // 2. virtio-pmem DAX path: read-only 2 MiB-aligned pmem + ephemeral: true.
        let pmem_opts = PrepareMountsOptions {
            enable_pmem_dax: true,
            shared_pmem_cache_dir: Some(base.join("pmem-cache")),
            ..PrepareMountsOptions::default()
        };
        let pmem_out =
            prepare_firecracker_mounts(&storage, &sb_pmem, &pol, &BTreeMap::new(), &pmem_opts)
                .expect("prepare pmem package caches");
        assert_eq!(pmem_out.pmem_devices.len(), 2);
        assert!(pmem_out.pmem_devices.iter().all(|p| p.read_only));
        assert!(matches!(
            &pmem_out.directives[0],
            GuestMountDirective::Pmem {
                mount_path,
                ephemeral: true,
                ..
            } if mount_path == "/.mabox/pkg-cache/uv"
        ));
        assert!(matches!(
            &pmem_out.directives[1],
            GuestMountDirective::Pmem {
                mount_path,
                ephemeral: true,
                ..
            } if mount_path == "/.mabox/pkg-cache/cargo"
        ));

        // 3. oci:// package cache attaches via read-only VFS mount.
        let oci_pol = SandboxPolicy {
            resolved_package_caches: vec![ResolvedPackageCacheLayer {
                cache_ref: "oci-pnpm@1.0".to_owned(),
                ecosystem: PackageCacheEcosystem::Pnpm,
                scope: PackageCacheScope::PublicImmutable,
                artifact_ref: "oci://ghcr.io/openma/pnpm-cache:v1".to_owned(),
                sha256: Some(blob.digest.as_str().to_owned()),
                mount_path: "/.mabox/pkg-cache/pnpm".to_owned(),
                env_defaults: BTreeMap::new(),
            }],
            ..SandboxPolicy::default()
        };
        let oci_out = prepare_firecracker_mounts(
            &storage,
            &sb_oci,
            &oci_pol,
            &BTreeMap::new(),
            &PrepareMountsOptions::default(),
        )
        .expect("prepare oci package cache");
        assert_eq!(oci_out.vfs_mounts.len(), 1);
        assert_eq!(oci_out.vfs_mounts[0].mount_id, 1);
        assert_eq!(oci_out.vfs_mounts[0].mount_name, "pkg_cache_0");
        assert!(oci_out.vfs_mounts[0].read_only);

        // 4. Cross-tenant TenantPrivate attachment fails closed.
        let mut cross_pol = pol.clone();
        cross_pol
            .labels
            .insert("mabox.tenant".to_owned(), "tenant-b".to_owned());
        let err = prepare_firecracker_mounts(
            &storage,
            &sb_cross,
            &cross_pol,
            &BTreeMap::new(),
            &PrepareMountsOptions::default(),
        )
        .expect_err("tenant-b must fail closed on tenant-a private cache");
        assert!(
            err.contains("cross-tenant") || err.contains("unauthorized"),
            "{err}"
        );

        // 5. Pure Firecracker pmem/VFS device-index helpers handle package caches, harnesses, and mounts.
        let empty = SandboxPolicy::default();
        assert!(!policy_may_use_pmem(&empty));
        assert!(!policy_has_vfs_mounts(&empty));
        assert_eq!(count_prior_pmem_devices(&empty), 0);

        let mut pkg_cas_pol = SandboxPolicy::default();
        pkg_cas_pol.resolved_package_caches.push(pub_uv);
        assert!(policy_may_use_pmem(&pkg_cas_pol));
        assert!(!policy_has_vfs_mounts(&pkg_cas_pol));
        assert_eq!(count_prior_pmem_devices(&pkg_cas_pol), 1);

        assert!(policy_may_use_pmem(&oci_pol));
        assert!(policy_has_vfs_mounts(&oci_pol));
        assert_eq!(count_prior_pmem_devices(&oci_pol), 0);

        let mut combined = pkg_cas_pol.clone();
        combined
            .resolved_package_caches
            .push(oci_pol.resolved_package_caches[0].clone());
        combined.resolved_harness = Some(mabox_control::ResolvedHarnessSpec {
            harness_ref: "h@1.0".to_owned(),
            artifact_ref: format_cas_ref(&blob.digest),
            mount_path: "/.mabox/harness".to_owned(),
            bin_rel_path: "bin".to_owned(),
            override_paths: Vec::new(),
            env_defaults: BTreeMap::new(),
            acp_command: Vec::new(),
        });
        combined.mounts.push(mabox_control::MountSpec {
            kind: MountKind::Shadow,
            source: "/tmp/s".to_owned(),
            mount_path: "/mnt/s".to_owned(),
            read_only: true,
            write_mode: MountWriteMode::ReadOnly,
            ..mabox_control::MountSpec::default()
        });
        assert!(policy_may_use_pmem(&combined));
        assert!(policy_has_vfs_mounts(&combined));
        assert_eq!(count_prior_pmem_devices(&combined), 3);

        // Shadow writable-only does not count toward prior pmem; ObjectStore counts as VFS & pmem.
        let mut vfs_only = SandboxPolicy::default();
        vfs_only.mounts.push(mabox_control::MountSpec {
            kind: MountKind::ObjectStore,
            source: "s3://b".to_owned(),
            mount_path: "/mnt/obj".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::ReadWrite,
            ..mabox_control::MountSpec::default()
        });
        assert!(policy_may_use_pmem(&vfs_only));
        assert!(policy_has_vfs_mounts(&vfs_only));
        assert_eq!(count_prior_pmem_devices(&vfs_only), 0);

        let mut shadow_rw = SandboxPolicy::default();
        shadow_rw.mounts.push(mabox_control::MountSpec {
            kind: MountKind::Shadow,
            source: "/tmp/rw".to_owned(),
            mount_path: "/mnt/rw".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::ReadWrite,
            ..mabox_control::MountSpec::default()
        });
        assert!(policy_may_use_pmem(&shadow_rw));
        assert!(!policy_has_vfs_mounts(&shadow_rw));
        assert_eq!(count_prior_pmem_devices(&shadow_rw), 0);

        let mut mem_only = SandboxPolicy::default();
        mem_only.mounts.push(mabox_control::MountSpec {
            kind: MountKind::Memory,
            source: String::new(),
            mount_path: "/mnt/mem".to_owned(),
            read_only: true,
            write_mode: MountWriteMode::ReadOnly,
            ..mabox_control::MountSpec::default()
        });
        assert!(!policy_may_use_pmem(&mem_only));
        assert!(!policy_has_vfs_mounts(&mem_only));
        assert_eq!(count_prior_pmem_devices(&mem_only), 0);

        let harness_oci = SandboxPolicy {
            resolved_harness: Some(mabox_control::ResolvedHarnessSpec {
                harness_ref: "h-oci@1.0".to_owned(),
                artifact_ref: "oci://ghcr.io/org/h:v1".to_owned(),
                mount_path: "/.mabox/harness".to_owned(),
                bin_rel_path: "bin".to_owned(),
                override_paths: Vec::new(),
                env_defaults: BTreeMap::new(),
                acp_command: Vec::new(),
            }),
            ..SandboxPolicy::default()
        };
        assert!(policy_may_use_pmem(&harness_oci));
        assert!(policy_has_vfs_mounts(&harness_oci));
        assert_eq!(count_prior_pmem_devices(&harness_oci), 0);

        let mut shadow_ephemeral = SandboxPolicy::default();
        shadow_ephemeral.mounts.push(mabox_control::MountSpec {
            kind: MountKind::Shadow,
            source: "/tmp/e".to_owned(),
            mount_path: "/mnt/e".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::Ephemeral,
            ..mabox_control::MountSpec::default()
        });
        assert!(policy_may_use_pmem(&shadow_ephemeral));
        assert!(!policy_has_vfs_mounts(&shadow_ephemeral));
        assert_eq!(count_prior_pmem_devices(&shadow_ephemeral), 1);

        // Co-located SharedPosix volume counts as VFS mount, whereas BlockUblk does not.
        let mut block_vol_pol = SandboxPolicy::default();
        block_vol_pol.mounts.push(mabox_control::MountSpec {
            name: "blk".to_owned(),
            kind: MountKind::Volume,
            mount_path: "/mnt/blk".to_owned(),
            volume: Some(mabox_control::VolumeMountConfig {
                volume_id: "vol-blk-1".to_owned(),
                driver: mabox_control::VolumeDriverKind::BlockUblk,
                size_mib: 64,
                epoch: 1,
                durable_lsn: 0,
                shared_posix: None,
                forked_from: None,
            }),
            ..mabox_control::MountSpec::default()
        });
        assert!(!policy_has_vfs_mounts(&block_vol_pol));

        let mut sp_pol = SandboxPolicy::default();
        sp_pol.mounts.push(mabox_control::MountSpec {
            name: "sp-rw".to_owned(),
            kind: MountKind::Volume,
            mount_path: "/ws-rw".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::ReadWrite,
            volume: Some(mabox_control::VolumeMountConfig {
                volume_id: "vol-sp-rw".to_owned(),
                driver: mabox_control::VolumeDriverKind::SharedPosix,
                size_mib: 64,
                epoch: 1,
                durable_lsn: 0,
                shared_posix: Some(mabox_control::SharedPosixVolumeConfig {
                    subpath: Some("sub/dir".to_owned()),
                    ..mabox_control::SharedPosixVolumeConfig::default()
                }),
                forked_from: None,
            }),
            ..mabox_control::MountSpec::default()
        });
        sp_pol.mounts.push(mabox_control::MountSpec {
            name: "sp-ro-flag".to_owned(),
            kind: MountKind::Volume,
            mount_path: "/ws-ro-flag".to_owned(),
            read_only: true,
            write_mode: MountWriteMode::ReadWrite,
            volume: Some(mabox_control::VolumeMountConfig {
                volume_id: "vol-sp-ro1".to_owned(),
                driver: mabox_control::VolumeDriverKind::SharedPosix,
                size_mib: 64,
                epoch: 1,
                durable_lsn: 0,
                shared_posix: Some(mabox_control::SharedPosixVolumeConfig {
                    subpath: Some("   ".to_owned()),
                    ..mabox_control::SharedPosixVolumeConfig::default()
                }),
                forked_from: None,
            }),
            ..mabox_control::MountSpec::default()
        });
        sp_pol.mounts.push(mabox_control::MountSpec {
            name: "sp-ro-mode".to_owned(),
            kind: MountKind::Volume,
            mount_path: "/ws-ro-mode".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::ReadOnly,
            volume: Some(mabox_control::VolumeMountConfig {
                volume_id: "vol-sp-ro2".to_owned(),
                driver: mabox_control::VolumeDriverKind::SharedPosix,
                size_mib: 64,
                epoch: 1,
                durable_lsn: 0,
                shared_posix: Some(mabox_control::SharedPosixVolumeConfig::default()),
                forked_from: None,
            }),
            ..mabox_control::MountSpec::default()
        });
        assert!(policy_has_vfs_mounts(&sp_pol));
        let prepared_sp = prepare_firecracker_mounts_with_resolver(
            &storage,
            &base.join("sb-sp"),
            &sp_pol,
            &BTreeMap::new(),
            &PrepareMountsOptions::default(),
            &SecretResolver::from_env(),
            Some("acme"),
        )
        .expect("prepare shared_posix mounts");
        assert_eq!(prepared_sp.vfs_mounts.len(), 3);
        assert!(!prepared_sp.vfs_mounts[0].read_only);
        assert_eq!(
            prepared_sp.vfs_mounts[0]
                .shared_posix
                .as_ref()
                .and_then(|s| s.subpath.as_deref()),
            Some("sub/dir")
        );
        assert!(prepared_sp.vfs_mounts[1].read_only);
        assert_eq!(
            prepared_sp.vfs_mounts[1]
                .shared_posix
                .as_ref()
                .and_then(|s| s.subpath.as_deref()),
            None
        );
        assert!(prepared_sp.vfs_mounts[2].read_only);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn persistent_volume_publish_sparse_clone_and_remove_are_strict() {
        let base = env::temp_dir().join(format!(
            "mabox-sm-vol-p1-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("mkdir");

        // publish_staged_volume_image: fresh publish, AlreadyExists race, and missing tmp error.
        let tmp1 = base.join(".tmp1");
        let dst = base.join("vol.img");
        fs::write(&tmp1, b"first").expect("write tmp1");
        publish_staged_volume_image(&tmp1, &dst).expect("publish fresh");
        assert_eq!(fs::read(&dst).expect("read dst"), b"first");
        assert!(!tmp1.exists());

        let tmp2 = base.join(".tmp2");
        fs::write(&tmp2, b"second").expect("write tmp2");
        publish_staged_volume_image(&tmp2, &dst).expect("AlreadyExists race keeps original");
        assert_eq!(fs::read(&dst).expect("read dst"), b"first");
        assert!(!tmp2.exists());

        let missing_tmp = base.join(".no-such-tmp");
        assert!(
            publish_staged_volume_image(&missing_tmp, &base.join("never.img")).is_err(),
            "missing tmp with non-existent dst must error"
        );

        // ensure_persistent_volume_image_or_sparse + allocate_sparse_volume_if_mke2fs_missing:
        // 1) Existing file returns Ok(false) without modifying.
        let true_opts = PrepareMountsOptions {
            volumes_root: Some(base.join("vols")),
            mke2fs_bin: Some(PathBuf::from("/usr/bin/true")),
            ..PrepareMountsOptions::default()
        };
        assert!(
            !ensure_persistent_volume_image_or_sparse(&dst, 16, &true_opts)
                .expect("existing file returns false")
        );
        // 2) Host formatter succeeds -> creates image and returns Ok(false).
        let host_fmt_path = base.join("vols").join("acme").join("formatted.img");
        assert!(
            !ensure_persistent_volume_image_or_sparse(&host_fmt_path, 16, &true_opts)
                .expect("host formatter returns false")
        );
        assert!(host_fmt_path.is_file());

        // 3) Deterministic sparse fallback on "mke2fs not found on host" (cross-platform!).
        let sparse_path = base.join("vols").join("acme").join("pg.img");
        assert!(
            !allocate_sparse_volume_if_mke2fs_missing(&sparse_path, 16, Ok(()))
                .expect("Ok(()) -> Ok(false)")
        );
        let created_sparse = allocate_sparse_volume_if_mke2fs_missing(
            &sparse_path,
            16,
            Err("mke2fs not found on host; install e2fsprogs".to_owned()),
        )
        .expect("missing mke2fs creates sparse");
        assert!(created_sparse);
        assert!(sparse_path.is_file());
        assert_eq!(
            fs::metadata(&sparse_path).expect("stat sparse").len(),
            u64::from(MIN_DISK_SIZE_MIB) * MIB
        );

        // 4) Non-"mke2fs not found" error propagates Err (guards match guard mutant).
        let bad_opts = PrepareMountsOptions {
            volumes_root: Some(base.join("vols")),
            mke2fs_bin: Some(PathBuf::from("/usr/bin/false")),
            ..PrepareMountsOptions::default()
        };
        let fail_path = base.join("vols").join("acme").join("fail.img");
        assert!(
            ensure_persistent_volume_image_or_sparse(&fail_path, 16, &bad_opts).is_err(),
            "mke2fs exit failure must not silently fall back to sparse"
        );
        assert!(
            allocate_sparse_volume_if_mke2fs_missing(
                &fail_path,
                16,
                Err("disk I/O error".to_owned())
            )
            .is_err()
        );

        // resolve_volumes_root_from_env respects non-empty override and falls back on None/empty.
        let vols_root = base.join("vols");
        assert_eq!(resolve_volumes_root_from_env(None, &vols_root), vols_root);
        assert_eq!(
            resolve_volumes_root_from_env(Some(std::ffi::OsStr::new("")), &vols_root),
            vols_root
        );
        let custom_vols = base.join("custom-vols");
        assert_eq!(
            resolve_volumes_root_from_env(Some(custom_vols.as_os_str()), &vols_root),
            custom_vols
        );

        // clone_persistent_volume_image: missing src fails, existing src clones.
        assert!(clone_persistent_volume_image(&vols_root, "acme", "no-such", "dst").is_err());
        let cloned =
            clone_persistent_volume_image(&vols_root, "acme", "pg", "pg-clone").expect("clone pg");
        assert!(cloned.is_file());
        assert_eq!(
            fs::metadata(&cloned).expect("stat clone").len(),
            u64::from(MIN_DISK_SIZE_MIB) * MIB
        );

        // remove_persistent_volume_image_at_root: removes .img, removes legacy .ext4, absent -> false, dir -> Err.
        assert!(remove_persistent_volume_image_at_root(&vols_root, "acme", "pg").expect("rm pg"));
        assert!(
            !remove_persistent_volume_image_at_root(&vols_root, "acme", "pg")
                .expect("rm pg again is false")
        );
        let legacy = vols_root.join("acme").join("legacy.ext4");
        fs::write(&legacy, b"ext4").expect("write legacy");
        assert!(
            remove_persistent_volume_image_at_root(&vols_root, "acme", "legacy")
                .expect("rm legacy")
        );
        let dir_obstacle = vols_root.join("acme").join("dirvol.img");
        fs::create_dir_all(&dir_obstacle).expect("mkdir obstacle");
        assert!(
            remove_persistent_volume_image_at_root(&vols_root, "acme", "dirvol").is_err(),
            "directory at .img path produces non-NotFound error"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
