//! Native Firecracker cloud mounts, persistent volume backing, built-in vault
//! secret images, and per-sandbox `ext4` disk expansion.
//!
//! This module implements host-side storage preparation so cloud Firecracker
//! sandboxes support `MountKind::Memory`, `MountKind::Shadow`,
//! `MountKind::Volume`, built-in `env://`/`file://` `VaultRef` secrets, and
//! configurable `disk_size_mib` rootfs expansion natively — without requiring
//! external `MABOX_MOUNT_HOOK` or `MABOX_VAULT_HOOK` scripts.
//!
//! External hooks remain strictly required (fail-closed) only for:
//! - `MountKind::HostPath` in cloud Firecracker (`MABOX_MOUNT_HOOK`)
//! - External secret manager URIs such as `vault://`, `gcp://`, or `aws-sm://`
//!   that are not satisfied via `secret_overrides` (`MABOX_VAULT_HOOK`).

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use mabox_control::{
    MIN_DISK_SIZE_MIB, MountKind, MountWriteMode, SandboxPolicy, VaultRef, validate_disk_size_mib,
    validate_volume_id,
};
use mabox_oci::{Ext4PackOptions, pack_ext4_rootfs};
use mabox_storage::{Digest, GcReport, LayerStore, StorageError, clone_file_cow, parse_cas_ref};
use serde::{Deserialize, Serialize};

const MIB: u64 = 1024 * 1024;
const DEFAULT_VOLUME_SIZE_MIB: u32 = 256;
const VAULT_MOUNT_DIR: &str = "/run/mabox-vaults";
static VOLUME_SYNC_SEQ: AtomicU64 = AtomicU64::new(1);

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
    /// Read-only lower `ext4` block device wrapped in a guest `tmpfs` overlayfs.
    Ephemeral,
}

impl BlkGuestMountMode {
    #[must_use]
    pub const fn as_boot_arg(self) -> &'static str {
        match self {
            Self::ReadOnly => "ro",
            Self::ReadWrite => "rw",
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
    /// Host-managed VFS (`ObjectStore`, `OciImage`, `VirtualFs`) attached via
    /// `FUSE-over-vsock` (`GUEST_VFS_VSOCK_PORT = 1028`, ADR-015 Phase 2).
    Vfs {
        mount_id: u32,
        mount_path: String,
        read_only: bool,
    },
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
    /// `cache_type = "Unsafe"` on CI profiles). Durable `ReadWrite` persistent
    /// volumes always have `is_ephemeral = false`.
    pub is_ephemeral: bool,
}

/// Writable persistent volume attached to a running sandbox that must be synced
/// back to durable CAS / object storage when the sandbox pauses or destroys.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AttachedWritableVolume {
    pub volume_id: String,
    pub host_path: PathBuf,
}

/// One host-managed VFS mount prepared for Firecracker `FUSE-over-vsock` (`port 1028`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedVfsMount {
    pub mount_id: u32,
    pub mount_name: String,
    pub mount_path: String,
    pub read_only: bool,
}

/// Output of [`prepare_firecracker_mounts`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PreparedFirecrackerMounts {
    pub drives: Vec<PreparedDrive>,
    pub directives: Vec<GuestMountDirective>,
    pub writable_volumes: Vec<AttachedWritableVolume>,
    /// Host-managed VFS mounts served over `GUEST_VFS_VSOCK_PORT` (`1028`).
    pub vfs_mounts: Vec<PreparedVfsMount>,
    /// `true` when at least one mount uses `MountKind::HostPath`.
    pub needs_external_mount_hook: bool,
    /// `true` when at least one `VaultRef` uses an external URI scheme not
    /// handled natively (`env://`, `file://`, or `secret_overrides`).
    pub needs_external_vault_hook: bool,
}

/// Optional overrides for ext4 image packing (used mainly in tests).
#[derive(Clone, Debug, Default)]
pub struct PrepareMountsOptions {
    pub mke2fs_bin: Option<PathBuf>,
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

/// Returns the node-local persistent volume image path inside `LayerStore`.
#[must_use]
pub fn volume_backing_path(storage: &LayerStore, volume_id: &str) -> PathBuf {
    storage
        .root()
        .join("volumes")
        .join(format!("{volume_id}.ext4"))
}

/// Returns the node-local directory path for directory-backed local runtimes
/// (`AppleVzRuntime`, `ContainerRuntime`, `LinuxNamespaceRuntime`, `WslRuntime`).
#[must_use]
pub fn local_volume_dir(state_dir: &Path, volume_id: &str) -> PathBuf {
    state_dir.join("volumes").join(volume_id)
}

/// Ensures a directory-backed local persistent volume exists and returns its path.
///
/// # Errors
///
/// Returns an error if `volume_id` is invalid or the directory cannot be created.
pub fn ensure_local_volume_dir(state_dir: &Path, volume_id: &str) -> Result<PathBuf, String> {
    validate_volume_id(volume_id).map_err(|e| e.to_string())?;
    let dir = local_volume_dir(state_dir, volume_id);
    fs::create_dir_all(&dir)
        .map_err(|err| format!("failed to create volume dir {}: {err}", dir.display()))?;
    Ok(dir)
}

/// Removes a directory-backed local persistent volume if present (along with
/// its CAS hydration digest marker).
///
/// # Errors
///
/// Returns [`io::Error`] if deletion fails for a reason other than `NotFound`.
pub fn remove_local_volume_dir(state_dir: &Path, volume_id: &str) -> Result<(), io::Error> {
    validate_volume_id(volume_id)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    let dir = local_volume_dir(state_dir, volume_id);
    let marker = state_dir
        .join("volumes")
        .join(format!(".{volume_id}.digest"));
    let _ = fs::remove_file(&marker);
    match fs::remove_dir_all(&dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Hydrates a directory-backed persistent volume from `LayerStore` CAS when
/// `volume_digest` is provided and differs from the locally cached digest marker.
///
/// Used by L1 `CrunRuntime` and L2 `GVisorRuntime` so CI caches and model
/// weights survive node destruction (e.g. per-tenant VM scale-to-zero).
///
/// # Errors
///
/// Returns a descriptive error if `volume_id` or `volume_digest` is invalid,
/// CAS download fails, or tar extraction encounters path traversal / I/O errors.
pub fn hydrate_local_volume_dir_from_cas(
    storage: &LayerStore,
    state_dir: &Path,
    volume_id: &str,
    volume_digest: Option<&str>,
) -> Result<PathBuf, String> {
    let vol_dir = ensure_local_volume_dir(state_dir, volume_id)?;
    let Some(raw_digest) = volume_digest.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(vol_dir);
    };
    let digest = match parse_cas_ref(raw_digest) {
        Some(res) => res.map_err(|err| format!("invalid volume_digest {raw_digest:?}: {err}"))?,
        None => Digest::parse(raw_digest)
            .map_err(|err| format!("invalid volume_digest {raw_digest:?}: {err}"))?,
    };
    let marker = state_dir
        .join("volumes")
        .join(format!(".{volume_id}.digest"));
    if let Ok(existing) = fs::read_to_string(&marker)
        && existing.trim() == digest.as_str()
        && vol_dir.is_dir()
    {
        return Ok(vol_dir);
    }

    let (_blob_ref, blob_path) = storage
        .ensure_blob_local(&digest)
        .map_err(|err| format!("failed to fetch volume {volume_id} ({digest}) from CAS: {err}"))?;

    let volumes_root = state_dir.join("volumes");
    let staging = unique_temp_dir(&volumes_root, &format!("hydrate-{volume_id}"))?;
    let unpack_res = unpack_volume_tar_safely(&blob_path, &staging);
    if let Err(err) = unpack_res {
        let _ = fs::remove_dir_all(&staging);
        return Err(err);
    }

    let backup = volumes_root.join(format!(
        ".{volume_id}.prev-{}",
        VOLUME_SYNC_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&backup);
    if vol_dir.exists() {
        fs::rename(&vol_dir, &backup).map_err(|err| {
            let _ = fs::remove_dir_all(&staging);
            format!("failed to rotate volume dir {}: {err}", vol_dir.display())
        })?;
    }
    if let Err(err) = fs::rename(&staging, &vol_dir) {
        if backup.exists() {
            let _ = fs::rename(&backup, &vol_dir);
        }
        let _ = fs::remove_dir_all(&staging);
        return Err(format!(
            "failed to promote hydrated volume dir {}: {err}",
            vol_dir.display()
        ));
    }
    let _ = fs::remove_dir_all(&backup);
    let _ = fs::write(&marker, digest.as_str().as_bytes());
    Ok(vol_dir)
}

/// Archives a directory-backed writable volume into a deterministic tar blob
/// in `LayerStore` CAS, updates the local digest marker, and returns the new
/// SHA-256 hex digest.
///
/// # Errors
///
/// Returns a descriptive error on archiving or CAS upload failure.
pub fn publish_local_volume_dir_to_cas(
    storage: &LayerStore,
    state_dir: &Path,
    volume_id: &str,
    vol_dir: &Path,
) -> Result<String, String> {
    validate_volume_id(volume_id).map_err(|e| e.to_string())?;
    if !vol_dir.is_dir() {
        return Err(format!(
            "volume directory {} does not exist",
            vol_dir.display()
        ));
    }
    let volumes_root = state_dir.join("volumes");
    fs::create_dir_all(&volumes_root).map_err(|err| err.to_string())?;
    let tmp_tar = volumes_root.join(format!(
        ".publish-{volume_id}-{}-{}.tar",
        std::process::id(),
        VOLUME_SYNC_SEQ.fetch_add(1, Ordering::Relaxed)
    ));

    let pack_res: Result<(), String> = (|| {
        let file = fs::File::create(&tmp_tar)
            .map_err(|err| format!("create temp volume tar {}: {err}", tmp_tar.display()))?;
        let mut builder = tar::Builder::new(file);
        append_volume_dir_to_tar(&mut builder, vol_dir, Path::new(""))?;
        builder
            .finish()
            .map_err(|err| format!("finish volume tar {}: {err}", tmp_tar.display()))?;
        Ok(())
    })();
    if let Err(err) = pack_res {
        let _ = fs::remove_file(&tmp_tar);
        return Err(err);
    }

    let put_res = storage
        .put_file(&tmp_tar)
        .map_err(|err| format!("upload volume {volume_id} tar to CAS failed: {err}"));
    let _ = fs::remove_file(&tmp_tar);
    let blob_ref = put_res?;
    let digest_hex = blob_ref.digest.as_str().to_owned();
    let marker = volumes_root.join(format!(".{volume_id}.digest"));
    let _ = fs::write(&marker, digest_hex.as_bytes());
    Ok(digest_hex)
}

/// Archives a directory tree deterministically into a `tar` file at `tar_path`.
///
/// # Errors
///
/// Returns a descriptive error on I/O or archive failure.
pub(crate) fn pack_directory_to_tar(src_dir: &Path, tar_path: &Path) -> Result<(), String> {
    if !src_dir.is_dir() {
        return Err(format!(
            "source directory {} does not exist",
            src_dir.display()
        ));
    }
    let file = fs::File::create(tar_path)
        .map_err(|err| format!("create tar {}: {err}", tar_path.display()))?;
    let mut builder = tar::Builder::new(file);
    append_volume_dir_to_tar(&mut builder, src_dir, Path::new(""))?;
    builder
        .finish()
        .map_err(|err| format!("finish tar {}: {err}", tar_path.display()))?;
    Ok(())
}

/// Safely unpacks a `tar` file into `dest_dir` with strict zip-slip path validation.
///
/// # Errors
///
/// Returns a descriptive error on path traversal or I/O failure.
pub(crate) fn unpack_directory_from_tar(tar_path: &Path, dest_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dest_dir)
        .map_err(|err| format!("create unpack destination {}: {err}", dest_dir.display()))?;
    unpack_volume_tar_safely(tar_path, dest_dir)
}

fn append_volume_dir_to_tar<W: io::Write>(
    builder: &mut tar::Builder<W>,
    dir: &Path,
    prefix: &Path,
) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|err| format!("read volume dir {}: {err}", dir.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for path in entries {
        let Some(name) = path.file_name() else {
            continue;
        };
        let rel = prefix.join(name);
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| format!("stat volume entry {}: {err}", path.display()))?;
        let ft = meta.file_type();
        if ft.is_dir() {
            builder
                .append_dir(&rel, &path)
                .map_err(|err| format!("tar dir {}: {err}", rel.display()))?;
            append_volume_dir_to_tar(builder, &path, &rel)?;
        } else if ft.is_file() {
            builder
                .append_path_with_name(&path, &rel)
                .map_err(|err| format!("tar file {}: {err}", rel.display()))?;
        } else if ft.is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&path)
                    .map_err(|err| format!("read symlink {}: {err}", path.display()))?;
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                header.set_mode(0o777);
                header.set_cksum();
                builder
                    .append_link(&mut header, &rel, target)
                    .map_err(|err| format!("tar symlink {}: {err}", rel.display()))?;
            }
        }
    }
    Ok(())
}

fn unpack_volume_tar_safely(tar_path: &Path, dest_dir: &Path) -> Result<(), String> {
    let file = fs::File::open(tar_path)
        .map_err(|err| format!("open volume tar {}: {err}", tar_path.display()))?;
    let mut archive = tar::Archive::new(file);
    let entries = archive
        .entries()
        .map_err(|err| format!("read volume tar entries: {err}"))?;
    for entry_res in entries {
        let mut entry = entry_res.map_err(|err| format!("volume tar entry error: {err}"))?;
        let rel = entry
            .path()
            .map_err(|err| format!("volume tar path error: {err}"))?
            .into_owned();
        if rel.is_absolute()
            || rel
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
        {
            return Err(format!(
                "volume tar entry escapes destination: {}",
                rel.display()
            ));
        }
        let target = dest_dir.join(&rel);
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            fs::create_dir_all(&target).map_err(|err| err.to_string())?;
        } else if entry_type.is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|err| err.to_string())?;
            }
            let mode = entry.header().mode().ok();
            let mut data = Vec::new();
            entry
                .read_to_end(&mut data)
                .map_err(|err| err.to_string())?;
            fs::write(&target, &data).map_err(|err| err.to_string())?;
            #[cfg(unix)]
            if let Some(m) = mode {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(m & 0o7777));
            }
            #[cfg(not(unix))]
            let _ = mode;
        } else if entry_type.is_symlink() {
            #[cfg(unix)]
            if let Ok(Some(link_target)) = entry.link_name() {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|err| err.to_string())?;
                }
                let _ = fs::remove_file(&target);
                let _ = std::os::unix::fs::symlink(link_target.as_ref(), &target);
            }
        }
    }
    Ok(())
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
                // Skip symlinks that resolve outside `canonical_src` to prevent
                // host file exfiltration into the sandbox image.
                if let Ok(resolved) = fs::canonicalize(&src_path)
                    && resolved.starts_with(&canonical_src)
                    && resolved.is_file()
                {
                    if let Some(parent) = dst_path.parent() {
                        fs::create_dir_all(parent).map_err(|err| err.to_string())?;
                    }
                    fs::copy(&resolved, &dst_path).map_err(|err| {
                        format!("failed to copy shadow file {}: {err}", resolved.display())
                    })?;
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
) -> Result<Option<Vec<u8>>, String> {
    if let Some(val) = secret_overrides
        .get(&vault.name)
        .or_else(|| secret_overrides.get(&vault.secret_ref))
    {
        return Ok(Some(val.as_bytes().to_vec()));
    }
    if let Some(var_name) = vault.secret_ref.strip_prefix("env://") {
        let var_name = var_name.trim();
        if var_name.is_empty() {
            return Err(format!(
                "vault {} has empty env:// variable name",
                vault.name
            ));
        }
        let value = env::var(var_name).map_err(|_| {
            format!(
                "vault {} secret_ref env://{var_name} is not set on host",
                vault.name
            )
        })?;
        return Ok(Some(value.into_bytes()));
    }
    if let Some(file_path) = vault.secret_ref.strip_prefix("file://") {
        let p = Path::new(file_path);
        if !p.is_absolute() {
            return Err(format!(
                "vault {} secret_ref {} must use an absolute path",
                vault.name, vault.secret_ref
            ));
        }
        let bytes = fs::read(p).map_err(|err| {
            format!(
                "vault {} failed to read secret file {}: {err}",
                vault.name,
                p.display()
            )
        })?;
        return Ok(Some(bytes));
    }
    // External secret URI scheme (e.g. `vault://`, `gcp://`, `aws-sm://`)
    // requires an operator-provided `MABOX_VAULT_HOOK`.
    Ok(None)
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

fn materialize_volume_image(
    storage: &LayerStore,
    volume_id: &str,
    size_mib: u32,
    storage_digest: Option<&str>,
    target_path: &Path,
    options: &PrepareMountsOptions,
) -> Result<(), String> {
    validate_volume_id(volume_id).map_err(|e| e.to_string())?;
    let size_mib = size_mib.max(MIN_DISK_SIZE_MIB);
    let backing = volume_backing_path(storage, volume_id);
    if let Some(parent) = backing.parent() {
        fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }

    if let Some(raw_digest) = storage_digest.map(str::trim).filter(|s| !s.is_empty()) {
        let hex = raw_digest.strip_prefix("sha256:").unwrap_or(raw_digest);
        let digest = Digest::parse(hex).map_err(|err| {
            format!("invalid storage_digest {raw_digest:?} on volume {volume_id}: {err}")
        })?;
        let (_blob, local_blob_path) = storage
            .ensure_blob_local(&digest)
            .map_err(|err| format!("failed to materialize volume {volume_id} blob {hex}: {err}"))?;
        clone_file_cow(&local_blob_path, target_path).map_err(|err| {
            format!(
                "failed to clone volume {volume_id} into {}: {err}",
                target_path.display()
            )
        })?;
        let _ = clone_file_cow(&local_blob_path, &backing);
        return Ok(());
    }

    if backing.is_file() {
        clone_file_cow(&backing, target_path).map_err(|err| {
            format!(
                "failed to clone local volume {volume_id} into {}: {err}",
                target_path.display()
            )
        })?;
        return Ok(());
    }

    // First-time volume provisioning: format an empty ext4 filesystem image of
    // `size_mib` MiB in `volumes/<volume_id>.ext4`, then CoW-clone it into the
    // sandbox's private mount directory.
    let empty_stage = unique_temp_dir(
        backing.parent().unwrap_or_else(|| Path::new(".")),
        "vol-init",
    )?;
    let pack_res = pack_ext4_rootfs(
        &empty_stage,
        &backing,
        &Ext4PackOptions {
            size_mib: Some(size_mib),
            min_size_mib: size_mib.min(MIN_DISK_SIZE_MIB),
            max_size_mib: size_mib.max(65_536),
            label: format!("vol-{}", &volume_id[..volume_id.len().min(12)]),
            mke2fs_bin: options.mke2fs_bin.clone(),
            ..Ext4PackOptions::default()
        },
    );
    let _ = fs::remove_dir_all(&empty_stage);
    pack_res.map_err(|err| format!("failed to initialize ext4 volume {volume_id}: {err}"))?;

    clone_file_cow(&backing, target_path).map_err(|err| {
        format!(
            "failed to clone initialized volume {volume_id} into {}: {err}",
            target_path.display()
        )
    })?;
    Ok(())
}

/// Prepares all native Firecracker mounts, persistent volumes, and built-in
/// `VaultRef` secret drives under `<sandbox_dir>/mounts/`.
///
/// # Errors
///
/// Returns an actionable error string when a mount source, volume image, or
/// built-in secret cannot be materialized or validated.
#[allow(clippy::too_many_lines)]
pub fn prepare_firecracker_mounts(
    storage: &LayerStore,
    sandbox_dir: &Path,
    policy: &SandboxPolicy,
    secret_overrides: &BTreeMap<String, String>,
    options: &PrepareMountsOptions,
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
                    clone_file_cow(&blob_path, &host_path)
                        .map_err(|err| format!("failed to clone shadow ext4: {err}"))?;
                } else {
                    let src = Path::new(&mount.source);
                    if src.is_file() {
                        clone_file_cow(src, &host_path).map_err(|err| {
                            format!("failed to clone shadow image {}: {err}", src.display())
                        })?;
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
                    } else {
                        return Err(format!(
                            "shadow mount {} source {} does not exist",
                            mount.name, mount.source
                        ));
                    }
                }

                let read_only = mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
                let (drive_ro, guest_mode) = if read_only {
                    (true, BlkGuestMountMode::ReadOnly)
                } else if mount.write_mode == MountWriteMode::Ephemeral {
                    (true, BlkGuestMountMode::Ephemeral)
                } else {
                    (false, BlkGuestMountMode::ReadWrite)
                };
                let dev = virtio_blk_device_name(out.drives.len())?;
                out.drives.push(PreparedDrive {
                    drive_id: format!("shadow_{idx}"),
                    relative_path,
                    host_path,
                    is_read_only: drive_ro,
                    is_ephemeral: mount.write_mode == MountWriteMode::Ephemeral,
                });
                out.directives.push(GuestMountDirective::Blk {
                    device: dev,
                    mount_path: mount.mount_path.clone(),
                    mode: guest_mode,
                });
            }
            MountKind::Volume => {
                if !needs_mounts_dir {
                    fs::create_dir_all(&mounts_dir).map_err(|err| err.to_string())?;
                    needs_mounts_dir = true;
                }
                validate_volume_id(&mount.source).map_err(|e| e.to_string())?;
                let filename = format!("vol_{}.ext4", mount.source);
                let host_path = mounts_dir.join(&filename);
                let relative_path = format!("mounts/{filename}");
                let size_mib = mount.volume_size_mib.unwrap_or(DEFAULT_VOLUME_SIZE_MIB);
                materialize_volume_image(
                    storage,
                    &mount.source,
                    size_mib,
                    mount.volume_digest.as_deref(),
                    &host_path,
                    options,
                )?;
                let read_only = mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
                let ephemeral = !read_only && mount.write_mode == MountWriteMode::Ephemeral;
                let dev = virtio_blk_device_name(out.drives.len())?;
                out.drives.push(PreparedDrive {
                    drive_id: format!("vol_{idx}"),
                    relative_path,
                    host_path: host_path.clone(),
                    is_read_only: read_only,
                    is_ephemeral: ephemeral,
                });
                out.directives.push(GuestMountDirective::Blk {
                    device: dev,
                    mount_path: mount.mount_path.clone(),
                    mode: if read_only {
                        BlkGuestMountMode::ReadOnly
                    } else {
                        BlkGuestMountMode::ReadWrite
                    },
                });
                if !read_only && !ephemeral {
                    out.writable_volumes.push(AttachedWritableVolume {
                        volume_id: mount.source.clone(),
                        host_path,
                    });
                }
            }
            MountKind::Block => {
                return Err(format!(
                    "mount {} uses MountKind::Block which is only supported on local Apple VZ microVMs (use MountKind::Shadow or MountKind::Volume on Firecracker)",
                    mount.name
                ));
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
                });
                out.directives.push(GuestMountDirective::Vfs {
                    mount_id,
                    mount_path: mount.mount_path.clone(),
                    read_only,
                });
            }
        }
    }

    // Resolve built-in VaultRef entries (`env://`, `file://`, or `secret_overrides`)
    // into a single shared read-only ext4 drive; flag unknown external URI schemes
    // so `apply_policy_hooks` fails closed when `MABOX_VAULT_HOOK` is unset.
    let mut builtin_secrets: Vec<(String, Vec<u8>)> = Vec::new();
    for vault in &policy.vaults {
        if let Some(bytes) = resolve_builtin_vault_secret(vault, secret_overrides)? {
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
            if let Err(err) = write_secret_file_0400(&staged_file, &bytes) {
                let _ = fs::remove_dir_all(&stage);
                return Err(err);
            }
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
        });
        out.directives.push(GuestMountDirective::Blk {
            device: dev,
            mount_path: VAULT_MOUNT_DIR.to_owned(),
            mode: BlkGuestMountMode::ReadOnly,
        });
        out.directives.extend(vault_binds);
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

/// Locally committed writable volume plus an immutable `CoW` snapshot file
/// safe to hash and publish into `LayerStore` CAS asynchronously.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedVolumePublish {
    pub volume_id: String,
    pub backing_path: PathBuf,
    pub publish_snapshot_path: PathBuf,
}

static PUBLISH_SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Atomically updates each node-local `volumes/<volume_id>.ext4` via O(1)
/// `CoW` clone + rename and takes an immutable `CoW` publish snapshot
/// (`volumes/.publish-<volume_id>-<pid>-<seq>.ext4`) so subsequent CAS hashing
/// can run either synchronously or on a background thread without racing newer
/// sandbox launches on the same node.
#[must_use]
pub fn stage_writable_volumes_locally(
    storage: &LayerStore,
    volumes: &[AttachedWritableVolume],
) -> Vec<(String, Result<StagedVolumePublish, String>)> {
    let mut results = Vec::with_capacity(volumes.len());
    for vol in volumes {
        if !vol.host_path.is_file() {
            continue;
        }
        let outcome = (|| -> Result<StagedVolumePublish, String> {
            let backing = volume_backing_path(storage, &vol.volume_id);
            let parent = backing
                .parent()
                .ok_or_else(|| format!("volume {} backing path has no parent", vol.volume_id))?;
            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
            let seq = PUBLISH_SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_backing = parent.join(format!(
                ".sync-{}-{}-{seq}.ext4",
                vol.volume_id,
                std::process::id()
            ));
            let _ = fs::remove_file(&tmp_backing);
            clone_file_cow(&vol.host_path, &tmp_backing).map_err(|err| {
                format!(
                    "failed to stage synced volume {} to {}: {err}",
                    vol.volume_id,
                    tmp_backing.display()
                )
            })?;
            fs::rename(&tmp_backing, &backing).map_err(|err| {
                let _ = fs::remove_file(&tmp_backing);
                format!(
                    "failed to atomically replace volume {} backing {}: {err}",
                    vol.volume_id,
                    backing.display()
                )
            })?;
            let publish_snapshot_path = parent.join(format!(
                ".publish-{}-{}-{seq}.ext4",
                vol.volume_id,
                std::process::id()
            ));
            let _ = fs::remove_file(&publish_snapshot_path);
            clone_file_cow(&backing, &publish_snapshot_path).map_err(|err| {
                format!(
                    "failed to create immutable publish snapshot for volume {}: {err}",
                    vol.volume_id
                )
            })?;
            Ok(StagedVolumePublish {
                volume_id: vol.volume_id.clone(),
                backing_path: backing,
                publish_snapshot_path,
            })
        })();
        results.push((vol.volume_id.clone(), outcome));
    }
    results
}

/// Publishes one locally staged immutable volume snapshot to `LayerStore` CAS
/// (and any configured remote artifact backend) and removes the temporary
/// snapshot file regardless of outcome.
///
/// # Errors
///
/// Returns a descriptive error string when CAS hashing or remote upload fails.
pub fn publish_staged_volume_to_cas(
    storage: &LayerStore,
    staged: &StagedVolumePublish,
) -> Result<String, String> {
    let result = storage
        .put_file(&staged.publish_snapshot_path)
        .map_err(|err| {
            format!(
                "failed to publish volume {} to CAS storage: {err}",
                staged.volume_id
            )
        });
    let _ = fs::remove_file(&staged.publish_snapshot_path);
    result.map(|blob| blob.digest.as_str().to_owned())
}

/// Best-effort cleanup of orphaned `.publish-*.ext4` or `.sync-*.ext4` staging
/// files left behind under `<storage>/volumes/` after an abrupt crash.
pub fn cleanup_stale_volume_staging_files(storage: &LayerStore) {
    let volumes_dir = storage.root().join("volumes");
    let Ok(entries) = fs::read_dir(&volumes_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if (name_str.starts_with(".publish-") || name_str.starts_with(".sync-"))
            && name_str.ends_with(".ext4")
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Persists modified writable volume images back into the local `volumes/`
/// cache and `LayerStore` CAS (including any configured remote artifact
/// backend), returning `(volume_id, Result<digest_hex, error>)` for each volume.
#[must_use]
pub fn sync_writable_volumes(
    storage: &LayerStore,
    volumes: &[AttachedWritableVolume],
) -> Vec<(String, Result<String, String>)> {
    stage_writable_volumes_locally(storage, volumes)
        .into_iter()
        .map(|(volume_id, staged)| match staged {
            Ok(item) => {
                let res = publish_staged_volume_to_cas(storage, &item);
                (volume_id, res)
            }
            Err(err) => (volume_id, Err(err)),
        })
        .collect()
}

/// Deletes the local persistent volume image from `LayerStore` and runs a
/// best-effort GC pass to reclaim unreferenced CAS blobs.
///
/// # Errors
///
/// Returns [`StorageError`] on fatal I/O or GC failure (concurrent GC passes
/// are tolerated and return `Ok(None)`).
pub fn remove_volume_storage(
    storage: &LayerStore,
    volume_id: &str,
) -> Result<Option<GcReport>, StorageError> {
    validate_volume_id(volume_id)
        .map_err(|err| StorageError::Backend(format!("invalid volume_id: {err}")))?;
    let backing = volume_backing_path(storage, volume_id);
    match fs::remove_file(&backing) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(StorageError::Io(err)),
    }
    match storage.gc(SystemTime::now()) {
        Ok(report) => Ok(Some(report)),
        Err(StorageError::GcInProgress) => Ok(None),
        Err(err) => Err(err),
    }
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
        use std::os::unix::fs::PermissionsExt;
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
    -t|-L|-O) shift 2 ;;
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
        fs::write(&script, body).expect("write mock mke2fs");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod mock mke2fs");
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
    #[allow(clippy::too_many_lines)]
    #[test]
    fn prepare_firecracker_mounts_handles_memory_shadow_volume_and_builtin_vaults() {
        let dir = temp_test_dir("fc-mounts");
        let storage = LayerStore::new(dir.join("storage"));
        let sandbox_dir = dir.join("sb-1");
        fs::create_dir_all(&sandbox_dir).expect("sandbox dir");

        let mock_mke2fs = write_mock_mke2fs_script(&dir);
        let opts = PrepareMountsOptions {
            mke2fs_bin: Some(mock_mke2fs),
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
                MountSpec {
                    name: "cache".into(),
                    kind: MountKind::Volume,
                    source: "vol-cache".into(),
                    mount_path: "/data".into(),
                    volume_size_mib: Some(128),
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
        assert_eq!(prepared.drives.len(), 3);
        assert_eq!(prepared.drives[0].relative_path, "mounts/shadow_1.ext4");
        assert!(prepared.drives[0].is_read_only);
        assert_eq!(
            prepared.drives[1].relative_path,
            "mounts/vol_vol-cache.ext4"
        );
        assert!(!prepared.drives[1].is_read_only);
        assert_eq!(prepared.drives[2].relative_path, "mounts/vaults.ext4");
        assert!(prepared.drives[2].is_read_only);

        // Shadow image contains `src/app.py` and excludes `.env`.
        let shadow_img = fs::read_to_string(&prepared.drives[0].host_path).expect("shadow img");
        assert!(shadow_img.contains("FILE:./src/app.py=print('hi')"));
        assert!(!shadow_img.contains(".env"));
        assert!(!shadow_img.contains("TOP_SECRET"));

        // Built-in vault image contains both secrets and no staging dir lingers.
        let vault_img = fs::read_to_string(&prepared.drives[2].host_path).expect("vault img");
        assert!(vault_img.contains("file-secret-value"));
        assert!(vault_img.contains("override-secret"));

        // Mutate the writable volume image and sync it back to CAS storage.
        fs::write(
            &prepared.writable_volumes[0].host_path,
            b"VOLUME_PERSISTED_DATA",
        )
        .expect("write volume data");
        let syncs = sync_writable_volumes(&storage, &prepared.writable_volumes);
        assert_eq!(syncs.len(), 1);
        let (vol_id, digest_res) = &syncs[0];
        assert_eq!(vol_id, "vol-cache");
        let digest = digest_res.as_ref().expect("synced digest").clone();
        assert_eq!(digest.len(), 64);

        // Second sandbox attaching the same volume by `volume_digest` receives the
        // exact persisted contents!
        let sandbox_dir_2 = dir.join("sb-2");
        fs::create_dir_all(&sandbox_dir_2).expect("sandbox dir 2");
        let policy_2 = SandboxPolicy {
            mounts: vec![MountSpec {
                name: "cache".into(),
                kind: MountKind::Volume,
                source: "vol-cache".into(),
                mount_path: "/data".into(),
                read_only: true,
                volume_size_mib: Some(128),
                volume_digest: Some(digest),
                ..MountSpec::default()
            }],
            ..SandboxPolicy::default()
        };
        let prepared_2 = prepare_firecracker_mounts(
            &storage,
            &sandbox_dir_2,
            &policy_2,
            &BTreeMap::new(),
            &opts,
        )
        .expect("prepare mounts sb-2");
        assert_eq!(prepared_2.writable_volumes, Vec::new());
        assert!(prepared_2.drives[0].is_read_only);
        assert!(!prepared_2.drives[0].is_ephemeral);
        assert_eq!(
            fs::read(&prepared_2.drives[0].host_path).expect("read persisted vol"),
            b"VOLUME_PERSISTED_DATA"
        );

        // Third sandbox mounting the SAME volume with `MountWriteMode::Ephemeral`
        // (branch-aware CI CoW cache clone) gets a private writable ext4 copy
        // seeded with the committed digest, marked `is_ephemeral = true`, and
        // omitted from `writable_volumes` so PR mutations never pollute `main`.
        let sandbox_dir_pr = dir.join("sb-pr-cow");
        fs::create_dir_all(&sandbox_dir_pr).expect("sandbox dir pr");
        let policy_pr = SandboxPolicy {
            mounts: vec![MountSpec {
                name: "ci-cache".into(),
                kind: MountKind::Volume,
                source: "vol-cache".into(),
                mount_path: "/cache".into(),
                read_only: false,
                write_mode: MountWriteMode::Ephemeral,
                volume_size_mib: Some(128),
                volume_digest: Some(
                    policy_2.mounts[0]
                        .volume_digest
                        .clone()
                        .expect("digest present"),
                ),
                ..MountSpec::default()
            }],
            ..SandboxPolicy::default()
        };
        let prepared_pr = prepare_firecracker_mounts(
            &storage,
            &sandbox_dir_pr,
            &policy_pr,
            &BTreeMap::new(),
            &opts,
        )
        .expect("prepare mounts sb-pr-cow");
        assert_eq!(prepared_pr.writable_volumes, Vec::new());
        assert!(!prepared_pr.drives[0].is_read_only);
        assert!(prepared_pr.drives[0].is_ephemeral);
        assert_eq!(
            prepared_pr.directives,
            vec![GuestMountDirective::Blk {
                device: "/dev/vdb".into(),
                mount_path: "/cache".into(),
                mode: BlkGuestMountMode::ReadWrite,
            }]
        );
        assert_eq!(
            fs::read(&prepared_pr.drives[0].host_path).expect("read pr cow vol"),
            b"VOLUME_PERSISTED_DATA"
        );
        fs::write(&prepared_pr.drives[0].host_path, b"PR_EPHEMERAL_MUTATION")
            .expect("mutate pr cow vol");
        // Durable backing volume remains completely untouched.
        assert_eq!(
            fs::read(volume_backing_path(&storage, "vol-cache")).expect("read durable backing"),
            b"VOLUME_PERSISTED_DATA"
        );

        // Removing volume storage cleans the backing file cleanly.
        assert!(volume_backing_path(&storage, "vol-cache").is_file());
        remove_volume_storage(&storage, "vol-cache").expect("remove volume");
        assert!(!volume_backing_path(&storage, "vol-cache").is_file());

        // HostPath & unknown vault:// still require external hooks (fail closed).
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
    fn stage_writable_volumes_locally_isolates_publish_snapshot_from_concurrent_overwrite() {
        let dir = temp_test_dir("async-vol-stage");
        let storage = LayerStore::new(dir.join("storage"));
        let sb_vol = dir.join("sb-main/mounts/vol_ci-cache.ext4");
        fs::create_dir_all(sb_vol.parent().expect("parent")).expect("mkdir");
        fs::write(&sb_vol, b"MAIN_CACHE_V1_BYTES").expect("write v1");

        let staged = stage_writable_volumes_locally(
            &storage,
            &[AttachedWritableVolume {
                volume_id: "ci-cache".to_owned(),
                host_path: sb_vol.clone(),
            }],
        );
        assert_eq!(staged.len(), 1);
        let item = staged[0]
            .1
            .as_ref()
            .expect("local CoW stage should succeed")
            .clone();
        assert_eq!(
            fs::read(&item.backing_path).expect("read live backing"),
            b"MAIN_CACHE_V1_BYTES"
        );
        assert!(item.publish_snapshot_path.is_file());

        // Simulate a newer `main` run overwriting the live local backing before
        // the background CAS publisher finishes hashing V1.
        fs::write(&item.backing_path, b"MAIN_CACHE_V2_CONCURRENT").expect("overwrite backing");

        let digest_v1 =
            publish_staged_volume_to_cas(&storage, &item).expect("publish isolated V1 snapshot");
        assert!(
            !item.publish_snapshot_path.exists(),
            "temporary publish snapshot must be removed after publish"
        );

        let parsed = Digest::parse(&digest_v1).expect("valid sha256 digest");
        let (_blob, cas_path) = storage.ensure_blob_local(&parsed).expect("fetch V1 blob");
        assert_eq!(
            fs::read(&cas_path).expect("read CAS blob"),
            b"MAIN_CACHE_V1_BYTES",
            "async CAS publish must hash the immutable V1 snapshot, never concurrent V2"
        );
        // Live local backing keeps V2 intact.
        assert_eq!(
            fs::read(&item.backing_path).expect("read live backing"),
            b"MAIN_CACHE_V2_CONCURRENT"
        );

        // Stale staging cleanup removes orphaned `.publish-*.ext4` files.
        let orphan = storage.root().join("volumes/.publish-stale-1-1.ext4");
        fs::write(&orphan, b"stale").expect("write orphan");
        cleanup_stale_volume_staging_files(&storage);
        assert!(!orphan.exists());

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
                    volume_size_mib: None,
                    volume_digest: None,
                    object_store: Some(mabox_control::ObjectStoreMountConfig {
                        endpoint: "https://oss-cn-hangzhou.aliyuncs.com".to_owned(),
                        bucket: "datasets".to_owned(),
                        ..mabox_control::ObjectStoreMountConfig::default()
                    }),
                    oci_image: None,
                    virtual_fs: None,
                },
                mabox_control::MountSpec {
                    name: "skills".to_owned(),
                    kind: MountKind::OciImage,
                    source: String::new(),
                    mount_path: "/mnt/skills".to_owned(),
                    read_only: false,
                    write_mode: MountWriteMode::ReadWrite,
                    hide_paths: Vec::new(),
                    volume_size_mib: None,
                    volume_digest: None,
                    object_store: None,
                    oci_image: Some(mabox_control::OciImageMountConfig {
                        image_ref: "ghcr.io/openma-ai/skills:v1".to_owned(),
                        ephemeral_cow: true,
                        ..mabox_control::OciImageMountConfig::default()
                    }),
                    virtual_fs: None,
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
}
