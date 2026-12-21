//! Shared EROFS lazy chunk backing (`RootfsChunkIndex` + `#85` peer cache),
//! Linux 5.19+ kernel `EROFS over fscache (ondemand)` capability probe,
//! `unsafe`-free `cachefiles` on-demand protocol codec & daemon, and shared
//! read-only EROFS lowerdir lease coordinator for L1 `crun` (Issue #91).
//!
//! All stateful protocol transitions delegate directly to the pure Sans-I/O
//! FVDD state machines in `mabox_core::fsm::node::erofs` (`CachefilesDemandFsm`
//! and `ErofsDomainLeaseFsm`, `INV-S14`). Zero `unsafe` code.

use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::env;
use std::fmt;
use std::fs::{self, File, OpenOptions};
#[cfg(target_os = "linux")]
use std::io;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

static COMPLETE_EROFS_HYDRATE_SEQ: AtomicU64 = AtomicU64::new(1);
const COMPLETE_EROFS_HYDRATE_CHUNK_BYTES: usize = 1_048_576;

use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::node::{
    CachefilesDemandEffect, CachefilesDemandEvent, CachefilesDemandFsm, CachefilesDemandState,
    ErofsDomainLeaseEffect, ErofsDomainLeaseEvent, ErofsDomainLeaseFsm, ErofsDomainLeaseState,
};
use mabox_oci::{EROFS_BLOCK_SIZE, has_erofs_superblock_magic, is_erofs_image_file};
use mabox_storage::{Digest, LayerStore, LazyChunkedRootfs};
use serde::{Deserialize, Serialize};

/// Linux `<uapi/linux/cachefiles.h>` opcode: kernel opens a cache object.
pub const CACHEFILES_OP_OPEN: u32 = 0;
/// Linux `<uapi/linux/cachefiles.h>` opcode: kernel withdraws/closes an object.
pub const CACHEFILES_OP_CLOSE: u32 = 1;
/// Linux `<uapi/linux/cachefiles.h>` opcode: kernel requests on-demand read miss.
pub const CACHEFILES_OP_READ: u32 = 2;
/// Fixed header size of `struct cachefiles_msg` (`4 * u32 = 16` bytes).
pub const CACHEFILES_MSG_HEADER_BYTES: usize = 16;
/// Hard upper bound on a single `cachefiles_msg` read from `/dev/cachefiles`.
pub const MAX_CACHEFILES_MSG_BYTES: usize = 4096;
/// Linux `_IOW(0x98, 1, int)` ioctl code for `CACHEFILES_IOC_READ_COMPLETE`.
pub const CACHEFILES_IOC_READ_COMPLETE: u64 = 0x4004_9801;
/// Default EROFS metadata prefix hydrated up front when opening a lazy chunked
/// `.erofs` image (1 MiB covers superblock + inode table + root dirs).
pub const DEFAULT_EROFS_LAZY_METADATA_PREFETCH_BYTES: u64 = 1024 * 1024;
/// Minimum Linux kernel version (`5.4`) with non-staging in-tree `erofs`
/// filesystem support for local loopback mounts (`mount -t erofs -o ro,loop`).
pub const MIN_EROFS_LOOPBACK_KERNEL: (u32, u32) = (5, 4);
/// Minimum Linux kernel version (`5.19`) introducing `EROFS over fscache` on-demand.
pub const MIN_EROFS_FSCACHE_KERNEL: (u32, u32) = (5, 19);

/// Active rootfs storage mode selected for L1 daemonless `crun` (`#293`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CrunRootfsStorageMode {
    /// Linux >= 5.19 with `CONFIG_EROFS_FS_ONDEMAND` + `/dev/cachefiles`:
    /// shared read-only EROFS over fscache (ondemand) + per-sandbox `overlayfs`.
    ErofsFscacheOverlay,
    /// Linux >= 5.4 (including Ubuntu 22.04 LTS kernel 5.15 and stock Ubuntu 24.04)
    /// with kernel `erofs` module: shared read-only loopback EROFS + per-sandbox `overlayfs`.
    ErofsLoopbackOverlay,
    /// Unpacked OCI/CAS directory lowerdir + per-sandbox `overlayfs`.
    #[default]
    Overlayfs,
    /// Direct per-sandbox `CoW` copy (when `overlayfs` is disabled).
    CowCopy,
}

impl CrunRootfsStorageMode {
    /// Returns the canonical human/machine label printed by `mabox dev` and `mabox doctor`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ErofsFscacheOverlay => "erofs+fscache",
            Self::ErofsLoopbackOverlay => "erofs-loopback+overlayfs",
            Self::Overlayfs => "overlayfs",
            Self::CowCopy => "cow-copy",
        }
    }
}

impl fmt::Display for CrunRootfsStorageMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// 1. Host Capability Probe: `probe_erofs_fscache()`
// ---------------------------------------------------------------------------

/// Typed readiness verdict returned by [`probe_erofs_fscache`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErofsFscacheReadiness {
    /// Linux >= 5.19 + `erofs` registered + `CONFIG_EROFS_FS_ONDEMAND` +
    /// `/dev/cachefiles` RW accessible.
    Ready,
    /// Host OS is not Linux (macOS / Windows).
    #[default]
    UnsupportedOs,
    /// Host Linux kernel version is older than 5.19 (or unparseable).
    KernelTooOld,
    /// `erofs` filesystem is not loaded or compiled into the kernel.
    ErofsFilesystemMissing,
    /// Kernel lacks `CONFIG_EROFS_FS_ONDEMAND` / `fscache` on-demand mode.
    OndemandUnavailable,
    /// `/dev/cachefiles` does not exist or cannot be opened read/write.
    CachefilesDeviceUnavailable,
}

/// Observational host probe for Linux kernel EROFS loopback (`>= 5.4`) and
/// `EROFS over fscache (ondemand)` (`>= 5.19`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ErofsFscacheCapabilities {
    pub readiness: ErofsFscacheReadiness,
    /// `true` when the host Linux kernel (`>= 5.4`, including Ubuntu 22.04 LTS
    /// kernel `5.15`) has `erofs` available for read-only loopback mounts
    /// (`mount -t erofs -o ro,loop`) + `overlayfs`, even when `>= 5.19`
    /// `fscache` on-demand is unavailable (`#293`).
    #[serde(default)]
    pub local_erofs_supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl ErofsFscacheCapabilities {
    /// Returns `true` iff every kernel prerequisite for EROFS+`fscache` on-demand
    /// is satisfied (required for lazy remote/chunked `.erofs` images).
    #[must_use]
    pub const fn supported(&self) -> bool {
        matches!(self.readiness, ErofsFscacheReadiness::Ready)
    }

    /// Returns `true` iff the host Linux kernel registers (or can autoload) the
    /// `erofs` filesystem and can mount complete local `.erofs` files read-only
    /// via loopback (`mount -t erofs -o ro,loop`), even on Linux 5.15 LTS
    /// (`< 5.19`) or when `CONFIG_EROFS_FS_ONDEMAND` / `/dev/cachefiles` is absent.
    #[must_use]
    pub const fn supports_local_erofs(&self) -> bool {
        self.local_erofs_supported
            || matches!(
                self.readiness,
                ErofsFscacheReadiness::Ready
                    | ErofsFscacheReadiness::OndemandUnavailable
                    | ErofsFscacheReadiness::CachefilesDeviceUnavailable
            )
    }

    /// Returns the active rootfs storage mode for L1 `crun` given whether
    /// `overlayfs` layering is enabled.
    #[must_use]
    pub const fn crun_storage_mode(&self, use_overlayfs: bool) -> CrunRootfsStorageMode {
        if self.supported() && use_overlayfs {
            CrunRootfsStorageMode::ErofsFscacheOverlay
        } else if self.supports_local_erofs() && use_overlayfs {
            CrunRootfsStorageMode::ErofsLoopbackOverlay
        } else if use_overlayfs {
            CrunRootfsStorageMode::Overlayfs
        } else {
            CrunRootfsStorageMode::CowCopy
        }
    }

    /// Returns `true` iff the host kernel can mount `backing` directly as a
    /// shared read-only EROFS `lowerdir`.
    #[must_use]
    pub const fn supports_backing(&self, backing: &ErofsBackingSource) -> bool {
        match backing {
            ErofsBackingSource::LocalFile { .. } => self.supports_local_erofs(),
            ErofsBackingSource::LazyChunked { .. } => self.supported(),
        }
    }
}

/// Parses the `(major, minor)` pair from a Linux kernel release string
/// (e.g. `"5.19.0-42-generic"` -> `Some((5, 19))`, `"6.8.12"` -> `Some((6, 8))`).
#[must_use]
pub fn parse_linux_kernel_major_minor(release: &str) -> Option<(u32, u32)> {
    let trimmed = release.trim();
    let mut parts = trimmed.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor_raw = parts.next()?;
    let minor_digits: String = minor_raw.chars().take_while(char::is_ascii_digit).collect();
    if minor_digits.is_empty() {
        return None;
    }
    let minor = minor_digits.parse::<u32>().ok()?;
    Some((major, minor))
}

/// Pure, cross-platform evaluator for host kernel `EROFS + fscache (ondemand)`
/// readiness from raw probe observations.
#[must_use]
pub fn evaluate_erofs_fscache_probe(
    kernel_release: &str,
    proc_filesystems: &str,
    kernel_config_hint: Option<&str>,
    sys_ondemand_hint: bool,
    cachefiles_rw: bool,
) -> ErofsFscacheCapabilities {
    let kernel_version = {
        let trimmed = kernel_release.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    };
    let Some((major, minor)) = parse_linux_kernel_major_minor(kernel_release) else {
        return ErofsFscacheCapabilities {
            readiness: ErofsFscacheReadiness::KernelTooOld,
            local_erofs_supported: false,
            kernel_version,
            detail: Some("unable to parse Linux kernel release version".to_owned()),
        };
    };

    let has_erofs = proc_filesystems
        .lines()
        .any(|line| line.split_whitespace().last() == Some("erofs"))
        || kernel_config_hint.is_some_and(|cfg| {
            cfg.lines().any(|line| {
                let trimmed = line.trim();
                trimmed == "CONFIG_EROFS_FS=y" || trimmed == "CONFIG_EROFS_FS=m"
            })
        });
    let local_erofs_supported = has_erofs && (major, minor) >= MIN_EROFS_LOOPBACK_KERNEL;

    if !has_erofs {
        return ErofsFscacheCapabilities {
            readiness: ErofsFscacheReadiness::ErofsFilesystemMissing,
            local_erofs_supported: false,
            kernel_version,
            detail: Some("`erofs` filesystem not registered in /proc/filesystems".to_owned()),
        };
    }

    if (major, minor) < MIN_EROFS_FSCACHE_KERNEL {
        return ErofsFscacheCapabilities {
            readiness: ErofsFscacheReadiness::KernelTooOld,
            local_erofs_supported,
            kernel_version,
            detail: Some(if local_erofs_supported {
                format!(
                    "kernel {major}.{minor} supports local EROFS loopback + overlayfs; EROFS+fscache on-demand requires >= 5.19"
                )
            } else {
                format!(
                    "kernel {major}.{minor} is older than required 5.4 for local EROFS loopback and 5.19 for EROFS+fscache on-demand"
                )
            }),
        };
    }

    let config_explicitly_disabled = kernel_config_hint.is_some_and(|cfg| {
        cfg.lines().any(|line| {
            let trimmed = line.trim();
            trimmed == "# CONFIG_EROFS_FS_ONDEMAND is not set"
                || trimmed == "CONFIG_EROFS_FS_ONDEMAND=n"
        })
    });
    let config_explicitly_enabled = kernel_config_hint.is_some_and(|cfg| {
        cfg.lines().any(|line| {
            let trimmed = line.trim();
            trimmed == "CONFIG_EROFS_FS_ONDEMAND=y" || trimmed == "CONFIG_EROFS_FS_ONDEMAND=m"
        })
    });
    if config_explicitly_disabled || (!config_explicitly_enabled && !sys_ondemand_hint) {
        return ErofsFscacheCapabilities {
            readiness: ErofsFscacheReadiness::OndemandUnavailable,
            local_erofs_supported,
            kernel_version,
            detail: Some(
                "CONFIG_EROFS_FS_ONDEMAND / fscache on-demand support not detected (local EROFS loopback + overlayfs active)"
                    .to_owned(),
            ),
        };
    }

    if !cachefiles_rw {
        return ErofsFscacheCapabilities {
            readiness: ErofsFscacheReadiness::CachefilesDeviceUnavailable,
            local_erofs_supported,
            kernel_version,
            detail: Some(
                "/dev/cachefiles is missing or not accessible read/write (local EROFS loopback + overlayfs active)"
                    .to_owned(),
            ),
        };
    }

    ErofsFscacheCapabilities {
        readiness: ErofsFscacheReadiness::Ready,
        local_erofs_supported: true,
        kernel_version,
        detail: Some(format!(
            "Linux {major}.{minor} EROFS over fscache (ondemand) ready"
        )),
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn supplement_proc_filesystems_with_erofs_module(
    filesystems: &str,
    erofs_module_dir_exists: bool,
) -> String {
    let mut out = filesystems.to_owned();
    // On stock Ubuntu 22.04/24.04 hosts `erofs` is built as a loadable
    // module (`CONFIG_EROFS_FS=m`) and does not appear in `/proc/filesystems`
    // until the first `mount -t erofs` autoloads `fs-erofs`.
    if !out
        .lines()
        .any(|line| line.split_whitespace().last() == Some("erofs"))
        && erofs_module_dir_exists
    {
        out.push_str("\terofs\n");
    }
    out
}

/// Probes host Linux kernel EROFS loopback (`>= 5.4`) and `>= 5.19`
/// `EROFS over fscache (ondemand)` readiness.
///
/// Cleanly returns [`ErofsFscacheReadiness::UnsupportedOs`] on macOS and Windows.
#[must_use]
pub fn probe_erofs_fscache() -> ErofsFscacheCapabilities {
    if env::var("MABOX_CRUN_EROFS_DISABLE").is_ok_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    }) {
        return ErofsFscacheCapabilities {
            readiness: ErofsFscacheReadiness::ErofsFilesystemMissing,
            local_erofs_supported: false,
            kernel_version: None,
            detail: Some("disabled via MABOX_CRUN_EROFS_DISABLE".to_owned()),
        };
    }

    if env::var("MABOX_EROFS_FSCACHE_DISABLE").is_ok_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    }) {
        return ErofsFscacheCapabilities {
            readiness: ErofsFscacheReadiness::OndemandUnavailable,
            local_erofs_supported: cfg!(target_os = "linux"),
            kernel_version: None,
            detail: Some("disabled via MABOX_EROFS_FSCACHE_DISABLE".to_owned()),
        };
    }

    #[cfg(not(target_os = "linux"))]
    {
        ErofsFscacheCapabilities {
            readiness: ErofsFscacheReadiness::UnsupportedOs,
            local_erofs_supported: false,
            kernel_version: None,
            detail: Some(
                "kernel EROFS requires Linux (>= 5.4 loopback, >= 5.19 fscache on-demand)"
                    .to_owned(),
            ),
        }
    }

    #[cfg(target_os = "linux")]
    {
        let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        let release_trimmed = release.trim();
        let raw_filesystems = fs::read_to_string("/proc/filesystems").unwrap_or_default();
        let config_path = format!("/boot/config-{release_trimmed}");
        let kernel_config = fs::read_to_string(config_path).ok();
        let erofs_module_dir_exists =
            Path::new(&format!("/lib/modules/{release_trimmed}/kernel/fs/erofs")).is_dir();
        let filesystems = supplement_proc_filesystems_with_erofs_module(
            &raw_filesystems,
            erofs_module_dir_exists,
        );
        let sys_ondemand = Path::new("/sys/fs/erofs").exists()
            && (fs::read_to_string("/sys/fs/erofs/features").is_ok_and(|f| f.contains("ondemand"))
                || Path::new("/sys/module/cachefiles/parameters").exists());
        let cachefiles_rw = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/cachefiles")
            .is_ok();
        evaluate_erofs_fscache_probe(
            &release,
            &filesystems,
            kernel_config.as_deref(),
            sys_ondemand,
            cachefiles_rw,
        )
    }
}

// ---------------------------------------------------------------------------
// 2. Shared EROFS Backing & Lazy 256 KiB Chunk Hydrator (CAS + RootfsChunkIndex)
// ---------------------------------------------------------------------------

/// Backing source for an immutable read-only `.erofs` image shared across
/// L2 `gVisor` (Sentry-native EROFS) and L1 `crun` (kernel EROFS+`fscache`).
#[derive(Clone, Debug)]
pub enum ErofsBackingSource {
    /// Complete immutable `.erofs` image present locally (local CAS blob or cached file).
    LocalFile {
        path: PathBuf,
        digest: Option<String>,
        size_bytes: u64,
    },
    /// Lazy 256 KiB zstd chunk-indexed `.erofs` backed by `mabox-storage`
    /// [`LazyChunkedRootfs`] (`RootfsChunkIndex` + `#85` AZ-local peer cache)
    /// without downloading multi-GiB images up front.
    LazyChunked {
        lazy: Box<LazyChunkedRootfs>,
        sparse_path: PathBuf,
    },
}

impl ErofsBackingSource {
    /// Total logical size in bytes of the `.erofs` image.
    #[must_use]
    pub fn size_bytes(&self) -> u64 {
        match self {
            Self::LocalFile { size_bytes, .. } => *size_bytes,
            Self::LazyChunked { lazy, .. } => lazy.logical_bytes(),
        }
    }

    /// Content-addressed SHA-256 hex digest of the logical `.erofs` image, if known.
    #[must_use]
    pub fn digest(&self) -> Option<&str> {
        match self {
            Self::LocalFile { digest, .. } => digest.as_deref(),
            Self::LazyChunked { lazy, .. } => Some(lazy.rootfs_digest().as_str()),
        }
    }

    /// Returns `true` when this backing hydrates chunks lazily via `RootfsChunkIndex`.
    #[must_use]
    pub const fn is_lazy_chunked(&self) -> bool {
        matches!(self, Self::LazyChunked { .. })
    }

    /// Returns the local host path (either the complete local CAS `.erofs` file
    /// or the sparse hydrated cache file for lazy chunked mode).
    #[must_use]
    pub fn host_path(&self) -> &Path {
        match self {
            Self::LocalFile { path, .. } => path,
            Self::LazyChunked { sparse_path, .. } => sparse_path,
        }
    }

    /// Reads exact logical bytes at `[offset..offset + buf.len())`, verifying
    /// per-chunk SHA-256 fail-closed on lazy chunk misses.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string on out-of-bounds read, I/O error, or
    /// chunk digest verification failure.
    pub fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let len = buf.len() as u64;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| "EROFS read range overflow".to_owned())?;
        if end > self.size_bytes() {
            return Err(format!(
                "EROFS read [{offset}..{end}) exceeds image size {}",
                self.size_bytes()
            ));
        }
        if buf.is_empty() {
            return Ok(());
        }
        match self {
            Self::LocalFile { path, .. } => {
                let mut file = File::open(path)
                    .map_err(|err| format!("open EROFS file {}: {err}", path.display()))?;
                file.seek(SeekFrom::Start(offset))
                    .map_err(|err| format!("seek EROFS file {}: {err}", path.display()))?;
                file.read_exact(buf)
                    .map_err(|err| format!("read EROFS file {}: {err}", path.display()))?;
                Ok(())
            }
            Self::LazyChunked { lazy, .. } => lazy
                .read_exact_at(offset, buf)
                .map_err(|err| format!("lazy EROFS chunk read at {offset}: {err}")),
        }
    }

    /// Hydrates `[offset..offset + len)` into the local sparse cache file (no-op
    /// for already-local files) without pulling untouched regions of the image.
    ///
    /// # Errors
    ///
    /// Returns an error string if range fetching or writing fails.
    pub fn hydrate_sparse_range(&self, offset: u64, len: u64) -> Result<usize, String> {
        match self {
            Self::LocalFile { .. } => Ok(0),
            Self::LazyChunked { lazy, sparse_path } => {
                if len == 0 {
                    return Ok(0);
                }
                let end = offset
                    .checked_add(len)
                    .ok_or_else(|| "lazy EROFS hydrate range overflow".to_owned())?;
                if end > lazy.logical_bytes() {
                    return Err(format!(
                        "lazy EROFS hydrate [{offset}..{end}) exceeds logical size {}",
                        lazy.logical_bytes()
                    ));
                }
                let len_usize = usize::try_from(len)
                    .map_err(|_| "lazy EROFS hydrate len exceeds usize".to_owned())?;
                let mut buf = vec![0_u8; len_usize];
                lazy.read_exact_at(offset, &mut buf)
                    .map_err(|err| format!("lazy EROFS chunk fetch at {offset}: {err}"))?;
                write_sparse_file_at(sparse_path, lazy.logical_bytes(), offset, &buf)?;
                Ok(buf.len())
            }
        }
    }

    /// Prepares the host-accessible `.erofs` file path: for local files returns
    /// directly; for lazy chunked images creates the sparse backing file and
    /// eagerly hydrates the leading EROFS superblock + metadata prefix
    /// (`<= max_prefetch_bytes`) while leaving bulk data blocks unhydrated until
    /// accessed.
    ///
    /// # Errors
    ///
    /// Returns an error string if the leading block fails EROFS magic validation
    /// or sparse file creation fails.
    pub fn prepare_host_backing(&self, max_prefetch_bytes: u64) -> Result<PathBuf, String> {
        match self {
            Self::LocalFile { path, .. } => Ok(path.clone()),
            Self::LazyChunked { lazy, sparse_path } => {
                let logical = lazy.logical_bytes();
                let prefix_len = logical.min(max_prefetch_bytes.max(EROFS_BLOCK_SIZE as u64));
                let mut prefix = vec![
                    0_u8;
                    usize::try_from(prefix_len)
                        .map_err(|_| "prefix len overflow".to_owned())?
                ];
                lazy.read_exact_at(0, &mut prefix)
                    .map_err(|err| format!("hydrate EROFS metadata prefix: {err}"))?;
                if !has_erofs_superblock_magic(&prefix) {
                    return Err(
                        "lazy CAS blob does not carry a valid EROFS v1 superblock".to_owned()
                    );
                }
                write_sparse_file_at(sparse_path, logical, 0, &prefix)?;
                lazy.prefetch_ext4_metadata(max_prefetch_bytes);
                Ok(sparse_path.clone())
            }
        }
    }

    /// Prepares a **complete, non-sparse** host `.erofs` file path for direct
    /// file consumers without an active kernel `/dev/cachefiles` or FUSE
    /// on-demand pager (such as gVisor `dev.gvisor.spec.rootfs.source` or
    /// Linux loopback `mount -t erofs -o ro,loop`).
    ///
    /// - For [`Self::LocalFile`], returns the verified local file directly.
    /// - For [`Self::LazyChunked`], atomically hydrates the entire logical
    ///   image into `<sparse_path>.complete` (validating EROFS v1 magic and
    ///   exact logical byte length) so consumers NEVER read zeroed holes from
    ///   an unbacked sparse file (`#292`).
    ///
    /// # Errors
    ///
    /// Returns an error string if the file is missing, fails EROFS v1 magic
    /// validation, or chunk hydration / atomic installation fails.
    pub fn prepare_complete_host_backing(&self) -> Result<PathBuf, String> {
        match self {
            Self::LocalFile { path, .. } => {
                if !path.is_file() {
                    return Err(format!(
                        "local EROFS backing file does not exist: {}",
                        path.display()
                    ));
                }
                Ok(path.clone())
            }
            Self::LazyChunked { lazy, sparse_path } => {
                let logical = lazy.logical_bytes();
                let mut complete_os = sparse_path.as_os_str().to_os_string();
                complete_os.push(".complete");
                let complete_path = PathBuf::from(complete_os);

                if let Ok(meta) = fs::metadata(&complete_path)
                    && meta.is_file()
                    && meta.len() == logical
                    && is_erofs_image_file(&complete_path).unwrap_or(false)
                {
                    return Ok(complete_path);
                }

                if let Some(parent) = complete_path.parent() {
                    fs::create_dir_all(parent).map_err(|err| {
                        format!(
                            "create complete EROFS cache dir {}: {err}",
                            parent.display()
                        )
                    })?;
                }
                let seq = COMPLETE_EROFS_HYDRATE_SEQ.fetch_add(1, Ordering::Relaxed);
                let mut tmp_os = complete_path.as_os_str().to_os_string();
                tmp_os.push(format!(".tmp.{}.{seq}", std::process::id()));
                let tmp_path = PathBuf::from(tmp_os);

                let hydrate_res = (|| -> Result<(), String> {
                    let mut out = File::create(&tmp_path).map_err(|err| {
                        format!("create temp EROFS file {}: {err}", tmp_path.display())
                    })?;
                    let mut buf = vec![0_u8; COMPLETE_EROFS_HYDRATE_CHUNK_BYTES];
                    let mut offset = 0_u64;
                    while let Some(remaining) = logical.checked_sub(offset) {
                        if remaining == 0 {
                            break;
                        }
                        let to_read = usize::try_from(
                            remaining.min(COMPLETE_EROFS_HYDRATE_CHUNK_BYTES as u64),
                        )
                        .map_err(|_| "EROFS hydrate chunk len overflow".to_owned())?;
                        lazy.read_exact_at(offset, &mut buf[..to_read])
                            .map_err(|err| {
                                format!("hydrate complete EROFS chunk at {offset}: {err}")
                            })?;
                        if offset == 0 && !has_erofs_superblock_magic(&buf[..to_read]) {
                            return Err("lazy CAS blob does not carry a valid EROFS v1 superblock"
                                .to_owned());
                        }
                        out.write_all(&buf[..to_read]).map_err(|err| {
                            format!("write complete EROFS file {}: {err}", tmp_path.display())
                        })?;
                        offset = offset.saturating_add(to_read as u64);
                    }
                    out.flush().map_err(|err| {
                        format!("flush complete EROFS file {}: {err}", tmp_path.display())
                    })?;
                    Ok(())
                })();

                if let Err(err) = hydrate_res {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err);
                }
                if let Err(err) = fs::rename(&tmp_path, &complete_path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!(
                        "install complete EROFS file {}: {err}",
                        complete_path.display()
                    ));
                }
                Ok(complete_path)
            }
        }
    }
}

fn write_sparse_file_at(
    path: &Path,
    logical_bytes: u64,
    offset: u64,
    data: &[u8],
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("create sparse EROFS dir {}: {err}", parent.display()))?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map_err(|err| format!("open sparse EROFS file {}: {err}", path.display()))?;
    if file
        .metadata()
        .map_err(|err| format!("stat sparse EROFS file {}: {err}", path.display()))?
        .len()
        != logical_bytes
    {
        file.set_len(logical_bytes)
            .map_err(|err| format!("size sparse EROFS file {}: {err}", path.display()))?;
    }
    file.seek(SeekFrom::Start(offset))
        .map_err(|err| format!("seek sparse EROFS file {}: {err}", path.display()))?;
    file.write_all(data)
        .map_err(|err| format!("write sparse EROFS file {}: {err}", path.display()))?;
    Ok(())
}

/// Resolves a CAS `digest` into a complete local [`ErofsBackingSource`] for
/// direct host-file consumers that do NOT attach an on-demand `/dev/cachefiles`
/// or FUSE pager (gVisor Sentry `dev.gvisor.spec.rootfs.source`, Linux loopback
/// `mount -t erofs -o ro,loop`).
///
/// Preference order:
/// 1. Verified local CAS `.erofs` file (`storage.local_object_path`),
/// 2. Complete monolithic blob via `storage.ensure_blob_local` (recovering
///    instantly from local `objects/blobs/sha256/...` after warm-cache eviction
///    or fetching from remote CAS without creating an unbacked sparse file),
/// 3. Seekable `RootfsChunkIndex` (`open_lazy_rootfs`) ONLY when the monolithic
///    blob is unavailable — callers must still call
///    [`ErofsBackingSource::prepare_complete_host_backing`] so every block is
///    hydrated before handing the path to `runsc` or `mount -o loop`.
///
/// Returns `Ok(None)` when the CAS blob is not an EROFS image.
///
/// # Errors
///
/// Returns an error string on storage I/O or digest verification failure.
pub fn resolve_complete_cas_erofs_backing(
    storage: &LayerStore,
    cache_dir: &Path,
    digest: &Digest,
) -> Result<Option<ErofsBackingSource>, String> {
    // 1. Fast local CAS hit (verified immutable file).
    if let Some(local_path) = storage.local_object_path(digest)
        && let Ok(blob_ref) = storage.verify(digest)
    {
        if is_erofs_image_file(&local_path).unwrap_or(false) {
            return Ok(Some(ErofsBackingSource::LocalFile {
                path: local_path,
                digest: Some(digest.as_str().to_owned()),
                size_bytes: blob_ref.bytes,
            }));
        }
        return Ok(None);
    }

    // 2. Complete monolithic blob from remote/local object store (e.g.
    //    `storage/objects/blobs/sha256/...` after warm-cache eviction).
    match storage.ensure_blob_local(digest) {
        Ok((blob_ref, local_path)) => {
            if is_erofs_image_file(&local_path).unwrap_or(false) {
                return Ok(Some(ErofsBackingSource::LocalFile {
                    path: local_path,
                    digest: Some(digest.as_str().to_owned()),
                    size_bytes: blob_ref.bytes,
                }));
            }
            Ok(None)
        }
        Err(ensure_err) => {
            // 3. Fallback when only the chunked index exists remotely: open
            //    lazy rootfs so `prepare_complete_host_backing()` can hydrate
            //    every chunk sequentially into a verified complete file.
            if let Ok(Some(lazy)) = storage.open_lazy_rootfs(digest) {
                let mut block0 = [0_u8; EROFS_BLOCK_SIZE];
                if lazy.read_exact_at(0, &mut block0).is_ok() && has_erofs_superblock_magic(&block0)
                {
                    let sparse_path = cache_dir.join(format!("{}.erofs", digest.as_str()));
                    return Ok(Some(ErofsBackingSource::LazyChunked {
                        lazy: Box::new(lazy),
                        sparse_path,
                    }));
                }
                return Ok(None);
            }
            Err(format!(
                "failed to resolve CAS EROFS digest {}: {ensure_err}",
                digest.as_str()
            ))
        }
    }
}

/// Resolves a CAS `digest` into an [`ErofsBackingSource`], preferring:
/// 1. Verified local CAS `.erofs` file (O(1), zero copy),
/// 2. Remote/peer-cached 256 KiB seekable `RootfsChunkIndex` (`open_lazy_rootfs`)
///    without downloading the full blob upfront,
/// 3. Full CAS blob download fallback when no chunk index is published.
///
/// Returns `Ok(None)` when the CAS blob is not an EROFS image (e.g., a legacy
/// tar archive or `ext4` image), enabling transparent fallback.
///
/// # Errors
///
/// Returns an error string on storage I/O or digest verification failure.
pub fn resolve_cas_erofs_backing(
    storage: &LayerStore,
    sparse_cache_dir: &Path,
    digest: &Digest,
) -> Result<Option<ErofsBackingSource>, String> {
    // 1. Fast local CAS hit (verified immutable file).
    if let Some(local_path) = storage.local_object_path(digest)
        && let Ok(blob_ref) = storage.verify(digest)
    {
        if is_erofs_image_file(&local_path).unwrap_or(false) {
            return Ok(Some(ErofsBackingSource::LocalFile {
                path: local_path,
                digest: Some(digest.as_str().to_owned()),
                size_bytes: blob_ref.bytes,
            }));
        }
        return Ok(None);
    }

    // 2. Lazy 256 KiB zstd `RootfsChunkIndex` (+ #85 AZ-local peer cache) — NO upfront full download!
    if let Ok(Some(lazy)) = storage.open_lazy_rootfs(digest) {
        let mut block0 = [0_u8; EROFS_BLOCK_SIZE];
        if lazy.logical_bytes() >= EROFS_BLOCK_SIZE as u64
            && lazy.read_exact_at(0, &mut block0).is_ok()
            && has_erofs_superblock_magic(&block0)
        {
            let sparse_path = sparse_cache_dir.join(format!("{}.erofs", digest.as_str()));
            return Ok(Some(ErofsBackingSource::LazyChunked {
                lazy: Box::new(lazy),
                sparse_path,
            }));
        }
        return Ok(None);
    }

    // 3. Fallback: materialize monolithic CAS blob locally and check EROFS magic.
    match storage.ensure_blob_local(digest) {
        Ok((blob_ref, local_path)) => {
            if is_erofs_image_file(&local_path).unwrap_or(false) {
                Ok(Some(ErofsBackingSource::LocalFile {
                    path: local_path,
                    digest: Some(digest.as_str().to_owned()),
                    size_bytes: blob_ref.bytes,
                }))
            } else {
                Ok(None)
            }
        }
        Err(err) => Err(format!(
            "failed to resolve CAS EROFS digest {}: {err}",
            digest.as_str()
        )),
    }
}

// ---------------------------------------------------------------------------
// 3. Linux `/dev/cachefiles` On-Demand Wire Codec (LangSec, Zero `unsafe`)
// ---------------------------------------------------------------------------

/// Errors produced when decoding untrusted/kernel `cachefiles_msg` frames.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CachefilesCodecError {
    TruncatedHeader {
        actual: usize,
    },
    OversizedMessage {
        len: u32,
    },
    LengthMismatch {
        declared: usize,
        actual: usize,
    },
    UnknownOpcode(u32),
    TruncatedPayload {
        opcode: u32,
        expected: usize,
        actual: usize,
    },
    InvalidOpenKeys,
    InvalidReadRange,
}

impl fmt::Display for CachefilesCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader { actual } => {
                write!(
                    f,
                    "cachefiles_msg header truncated ({actual} < {CACHEFILES_MSG_HEADER_BYTES})"
                )
            }
            Self::OversizedMessage { len } => {
                write!(
                    f,
                    "cachefiles_msg len {len} exceeds max {MAX_CACHEFILES_MSG_BYTES}"
                )
            }
            Self::LengthMismatch { declared, actual } => {
                write!(
                    f,
                    "cachefiles_msg len mismatch: declared={declared}, actual={actual}"
                )
            }
            Self::UnknownOpcode(op) => write!(f, "unknown cachefiles opcode {op}"),
            Self::TruncatedPayload {
                opcode,
                expected,
                actual,
            } => write!(
                f,
                "cachefiles opcode {opcode} payload truncated: expected >= {expected}, got {actual}"
            ),
            Self::InvalidOpenKeys => {
                f.write_str("cachefiles OPEN volume_key/cookie_key sizes out of payload bounds")
            }
            Self::InvalidReadRange => {
                f.write_str("cachefiles READ length is zero or offset+len overflows u64")
            }
        }
    }
}

impl std::error::Error for CachefilesCodecError {}

/// Decoded kernel request read from `/dev/cachefiles` (`struct cachefiles_msg`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CachefilesRequest {
    Open {
        msg_id: u32,
        object_id: u32,
        anon_fd: u32,
        flags: u32,
        volume_key: String,
        cookie_key: Vec<u8>,
    },
    Read {
        msg_id: u32,
        object_id: u32,
        offset: u64,
        len: u64,
    },
    Close {
        msg_id: u32,
        object_id: u32,
    },
}

/// Decodes one binary `struct cachefiles_msg` frame fail-closed with zero `unsafe`.
///
/// # Errors
///
/// Returns [`CachefilesCodecError`] on truncated, oversized, unknown-opcode,
/// or out-of-bounds payloads.
pub fn decode_cachefiles_msg(bytes: &[u8]) -> Result<CachefilesRequest, CachefilesCodecError> {
    if bytes.len() < CACHEFILES_MSG_HEADER_BYTES {
        return Err(CachefilesCodecError::TruncatedHeader {
            actual: bytes.len(),
        });
    }
    let msg_id = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let opcode = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let declared_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let object_id = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);

    let declared_usize = usize::try_from(declared_len)
        .map_err(|_| CachefilesCodecError::OversizedMessage { len: declared_len })?;
    if !(CACHEFILES_MSG_HEADER_BYTES..=MAX_CACHEFILES_MSG_BYTES).contains(&declared_usize) {
        return Err(CachefilesCodecError::OversizedMessage { len: declared_len });
    }
    if bytes.len() < declared_usize {
        return Err(CachefilesCodecError::LengthMismatch {
            declared: declared_usize,
            actual: bytes.len(),
        });
    }

    let payload = &bytes[CACHEFILES_MSG_HEADER_BYTES..declared_usize];
    match opcode {
        CACHEFILES_OP_OPEN => {
            if payload.len() < 16 {
                return Err(CachefilesCodecError::TruncatedPayload {
                    opcode,
                    expected: 16,
                    actual: payload.len(),
                });
            }
            let vol_len = usize::try_from(u32::from_le_bytes([
                payload[0], payload[1], payload[2], payload[3],
            ]))
            .map_err(|_| CachefilesCodecError::InvalidOpenKeys)?;
            let cookie_len = usize::try_from(u32::from_le_bytes([
                payload[4], payload[5], payload[6], payload[7],
            ]))
            .map_err(|_| CachefilesCodecError::InvalidOpenKeys)?;
            let anon_fd = u32::from_le_bytes([payload[8], payload[9], payload[10], payload[11]]);
            let flags = u32::from_le_bytes([payload[12], payload[13], payload[14], payload[15]]);
            let keys_buf = &payload[16..];
            let total_keys = vol_len
                .checked_add(cookie_len)
                .ok_or(CachefilesCodecError::InvalidOpenKeys)?;
            if vol_len == 0 || total_keys > keys_buf.len() {
                return Err(CachefilesCodecError::InvalidOpenKeys);
            }
            let raw_vol = &keys_buf[..vol_len];
            let vol_trimmed_len = raw_vol
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_vol.len());
            let volume_key = String::from_utf8_lossy(&raw_vol[..vol_trimmed_len]).into_owned();
            let cookie_key = keys_buf[vol_len..total_keys].to_vec();
            Ok(CachefilesRequest::Open {
                msg_id,
                object_id,
                anon_fd,
                flags,
                volume_key,
                cookie_key,
            })
        }
        CACHEFILES_OP_CLOSE => Ok(CachefilesRequest::Close { msg_id, object_id }),
        CACHEFILES_OP_READ => {
            if payload.len() < 16 {
                return Err(CachefilesCodecError::TruncatedPayload {
                    opcode,
                    expected: 16,
                    actual: payload.len(),
                });
            }
            let offset = u64::from_le_bytes(payload[0..8].try_into().unwrap_or([0; 8]));
            let len = u64::from_le_bytes(payload[8..16].try_into().unwrap_or([0; 8]));
            if len == 0 || offset.checked_add(len).is_none() {
                return Err(CachefilesCodecError::InvalidReadRange);
            }
            Ok(CachefilesRequest::Read {
                msg_id,
                object_id,
                offset,
                len,
            })
        }
        other => Err(CachefilesCodecError::UnknownOpcode(other)),
    }
}

/// Encodes one [`CachefilesRequest`] into the Linux `<uapi/linux/cachefiles.h>`
/// binary `struct cachefiles_msg` format (used for deterministic round-trip and
/// kernel-simulation tests).
#[must_use]
pub fn encode_cachefiles_msg(req: &CachefilesRequest) -> Vec<u8> {
    let mut payload = Vec::new();
    let (msg_id, opcode, object_id) = match req {
        CachefilesRequest::Open {
            msg_id,
            object_id,
            anon_fd,
            flags,
            volume_key,
            cookie_key,
        } => {
            let mut vol_bytes = volume_key.as_bytes().to_vec();
            vol_bytes.push(0); // kernel volume_key is NUL-terminated
            let vol_len = u32::try_from(vol_bytes.len()).unwrap_or(u32::MAX);
            let cookie_len = u32::try_from(cookie_key.len()).unwrap_or(u32::MAX);
            payload.extend_from_slice(&vol_len.to_le_bytes());
            payload.extend_from_slice(&cookie_len.to_le_bytes());
            payload.extend_from_slice(&anon_fd.to_le_bytes());
            payload.extend_from_slice(&flags.to_le_bytes());
            payload.extend_from_slice(&vol_bytes);
            payload.extend_from_slice(cookie_key);
            (*msg_id, CACHEFILES_OP_OPEN, *object_id)
        }
        CachefilesRequest::Close { msg_id, object_id } => {
            (*msg_id, CACHEFILES_OP_CLOSE, *object_id)
        }
        CachefilesRequest::Read {
            msg_id,
            object_id,
            offset,
            len,
        } => {
            payload.extend_from_slice(&offset.to_le_bytes());
            payload.extend_from_slice(&len.to_le_bytes());
            (*msg_id, CACHEFILES_OP_READ, *object_id)
        }
    };
    let total_len = u32::try_from(CACHEFILES_MSG_HEADER_BYTES + payload.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(CACHEFILES_MSG_HEADER_BYTES + payload.len());
    out.extend_from_slice(&msg_id.to_le_bytes());
    out.extend_from_slice(&opcode.to_le_bytes());
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(&object_id.to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

/// Formats the `/dev/cachefiles` bind command sequence for on-demand mode.
#[must_use]
pub fn format_cachefiles_bind_commands(cache_dir: &Path, tag: &str) -> Vec<String> {
    vec![
        format!("dir {}", cache_dir.display()),
        format!("tag {tag}"),
        "bind ondemand".to_owned(),
    ]
}

/// Formats the `copen` control reply written to `/dev/cachefiles`.
#[must_use]
pub fn format_cachefiles_copen_reply(msg_id: u32, result: Result<u64, i32>) -> String {
    match result {
        Ok(size_bytes) => format!("copen {msg_id},{size_bytes}"),
        Err(errno) => {
            let neg = -errno.abs().max(1);
            format!("copen {msg_id},{neg}")
        }
    }
}

/// Formats the `cread` completion command for `/dev/cachefiles`.
#[must_use]
pub fn format_cachefiles_cread_reply(msg_id: u32) -> String {
    format!("cread {msg_id}")
}

// ---------------------------------------------------------------------------
// 4. `CachefilesDemandDaemon`: Pure-FSM-Driven On-Demand Chunk Server
// ---------------------------------------------------------------------------

/// Low-level I/O transport for `/dev/cachefiles` control messages and per-object
/// sparse backing writes (abstracted for real Linux `/dev/cachefiles` and
/// deterministic cross-platform simulation tests).
pub trait CachefilesTransport: fmt::Debug + Send + Sync {
    /// Writes a text control command (`dir`, `tag`, `bind ondemand`, `copen`, `cread`).
    ///
    /// # Errors
    ///
    /// Returns an error string on I/O failure.
    fn write_control(&self, cmd: &str) -> Result<(), String>;

    /// Writes hydrated EROFS chunk bytes into the kernel-assigned anonymous
    /// backing file at `offset`.
    ///
    /// # Errors
    ///
    /// Returns an error string on I/O failure.
    fn write_backing_at(
        &self,
        object_id: u32,
        anon_fd: u32,
        offset: u64,
        data: &[u8],
    ) -> Result<(), String>;

    /// Signals completion (or error) of a pending `CACHEFILES_OP_READ` request.
    ///
    /// # Errors
    ///
    /// Returns an error string if acknowledging the read fails.
    fn finish_read(
        &self,
        object_id: u32,
        anon_fd: u32,
        msg_id: u32,
        ok: bool,
    ) -> Result<(), String>;

    /// Closes the kernel-assigned anonymous file descriptor for `object_id`.
    fn close_anon_fd(&self, object_id: u32, anon_fd: u32);

    /// Closes the control device on daemon shutdown.
    fn close_device(&self);
}

/// Safe wrapper around an anonymous file descriptor whose ownership was
/// transferred from the Linux kernel via `/dev/cachefiles` `CACHEFILES_OP_OPEN`
/// so `nix::unistd::close` can tear it down without `unsafe` code.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct KernelOwnedAnonFd(std::os::fd::RawFd);

#[cfg(unix)]
impl std::os::fd::IntoRawFd for KernelOwnedAnonFd {
    fn into_raw_fd(self) -> std::os::fd::RawFd {
        self.0
    }
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn close_kernel_anon_fd(raw_fd: i32) {
    let _ = nix::unistd::close(KernelOwnedAnonFd(raw_fd));
}

/// Safe (`unsafe`-free) Linux `/dev/cachefiles` transport using cached
/// `/proc/self/fd/<fd>` handles for sparse backing writes and
/// `nix::unistd::close` for fd teardown.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct LinuxCachefilesTransport {
    dev: Mutex<Option<File>>,
    opened_backing_fds: Mutex<HashMap<u32, Arc<File>>>,
}

#[cfg(target_os = "linux")]
impl LinuxCachefilesTransport {
    /// Opens `/dev/cachefiles` read/write.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if `/dev/cachefiles` cannot be opened.
    pub fn open() -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/cachefiles")?;
        Ok(Self {
            dev: Mutex::new(Some(file)),
            opened_backing_fds: Mutex::new(HashMap::new()),
        })
    }

    /// Reads the next raw `struct cachefiles_msg` frame from `/dev/cachefiles`.
    ///
    /// # Errors
    ///
    /// Returns an error string on read or codec failure.
    pub fn read_next_request(&self) -> Result<Option<CachefilesRequest>, String> {
        let mut buf = [0_u8; MAX_CACHEFILES_MSG_BYTES];
        let n = {
            let mut guard = self.dev.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(file) = guard.as_mut() else {
                return Ok(None);
            };
            file.read(&mut buf)
                .map_err(|err| format!("read /dev/cachefiles: {err}"))?
        };
        if n == 0 {
            return Ok(None);
        }
        decode_cachefiles_msg(&buf[..n])
            .map(Some)
            .map_err(|err| format!("decode /dev/cachefiles message: {err}"))
    }
}

#[cfg(target_os = "linux")]
impl CachefilesTransport for LinuxCachefilesTransport {
    fn write_control(&self, cmd: &str) -> Result<(), String> {
        let mut guard = self.dev.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(file) = guard.as_mut() else {
            return Err("cachefiles device already closed".to_owned());
        };
        file.write_all(cmd.as_bytes())
            .map_err(|err| format!("write /dev/cachefiles cmd {cmd:?}: {err}"))
    }

    fn write_backing_at(
        &self,
        _object_id: u32,
        anon_fd: u32,
        offset: u64,
        data: &[u8],
    ) -> Result<(), String> {
        use std::os::unix::fs::FileExt;
        let cached = {
            let guard = self
                .opened_backing_fds
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.get(&anon_fd).cloned()
        };
        let file = if let Some(hit) = cached {
            hit
        } else {
            let path = format!("/proc/self/fd/{anon_fd}");
            let opened = Arc::new(
                OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .map_err(|err| format!("open {path}: {err}"))?,
            );
            let mut guard = self
                .opened_backing_fds
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            Arc::clone(guard.entry(anon_fd).or_insert_with(|| Arc::clone(&opened)))
        };
        file.write_all_at(data, offset)
            .map_err(|err| format!("pwrite /proc/self/fd/{anon_fd} at {offset}: {err}"))
    }

    fn finish_read(
        &self,
        _object_id: u32,
        _anon_fd: u32,
        msg_id: u32,
        ok: bool,
    ) -> Result<(), String> {
        if ok {
            let reply = format_cachefiles_cread_reply(msg_id);
            self.write_control(&reply)
        } else {
            Ok(())
        }
    }

    fn close_anon_fd(&self, _object_id: u32, anon_fd: u32) {
        {
            let mut guard = self
                .opened_backing_fds
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.remove(&anon_fd);
        }
        if let Ok(raw_fd) = i32::try_from(anon_fd) {
            close_kernel_anon_fd(raw_fd);
        }
    }

    fn close_device(&self) {
        {
            let mut guard = self
                .opened_backing_fds
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.clear();
        }
        let mut guard = self.dev.lock().unwrap_or_else(PoisonError::into_inner);
        guard.take();
    }
}

/// Deterministic in-memory [`CachefilesTransport`] for cross-platform E2E
/// verification of `copen`/`cread`/`cclose` and sparse backing hydration.
#[derive(Debug, Default)]
pub struct InMemoryCachefilesTransport {
    inner: Mutex<InMemoryCachefilesState>,
}

#[derive(Debug, Default)]
struct InMemoryCachefilesState {
    commands: Vec<String>,
    /// Sparse backing bytes hydrated per `object_id` (keyed by byte offset).
    hydrated_pages: BTreeMap<u32, BTreeMap<u64, Vec<u8>>>,
    completed_reads: Vec<(u32, u32, bool)>,
    closed_fds: Vec<(u32, u32)>,
    device_closed: bool,
}

impl InMemoryCachefilesTransport {
    /// Creates an empty in-memory transport.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns all control commands written to `/dev/cachefiles` in order.
    #[must_use]
    pub fn commands(&self) -> Vec<String> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .commands
            .clone()
    }

    /// Returns all `(object_id, msg_id, ok)` read completions.
    #[must_use]
    pub fn completed_reads(&self) -> Vec<(u32, u32, bool)> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .completed_reads
            .clone()
    }

    /// Returns all closed `(object_id, anon_fd)` pairs.
    #[must_use]
    pub fn closed_fds(&self) -> Vec<(u32, u32)> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .closed_fds
            .clone()
    }

    /// Reads hydrated bytes written for `object_id` at `offset` (if present).
    #[must_use]
    pub fn hydrated_slice(&self, object_id: u32, offset: u64) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .hydrated_pages
            .get(&object_id)
            .and_then(|m| m.get(&offset))
            .cloned()
    }

    /// Returns whether the transport device has been closed.
    #[must_use]
    pub fn is_device_closed(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .device_closed
    }
}

impl CachefilesTransport for InMemoryCachefilesTransport {
    fn write_control(&self, cmd: &str) -> Result<(), String> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .commands
            .push(cmd.to_owned());
        Ok(())
    }

    fn write_backing_at(
        &self,
        object_id: u32,
        _anon_fd: u32,
        offset: u64,
        data: &[u8],
    ) -> Result<(), String> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .hydrated_pages
            .entry(object_id)
            .or_default()
            .insert(offset, data.to_vec());
        Ok(())
    }

    fn finish_read(
        &self,
        object_id: u32,
        _anon_fd: u32,
        msg_id: u32,
        ok: bool,
    ) -> Result<(), String> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.completed_reads.push((object_id, msg_id, ok));
        if ok {
            guard.commands.push(format_cachefiles_cread_reply(msg_id));
        }
        Ok(())
    }

    fn close_anon_fd(&self, object_id: u32, anon_fd: u32) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .closed_fds
            .push((object_id, anon_fd));
    }

    fn close_device(&self) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .device_closed = true;
    }
}

/// Live observability snapshot of a [`CachefilesDemandDaemon`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CachefilesDaemonStats {
    pub opens_served: u64,
    pub opens_rejected: u64,
    pub reads_served: u64,
    pub reads_failed: u64,
    pub bytes_hydrated_on_miss: u64,
    pub closes_handled: u64,
    pub active_objects: usize,
}

#[derive(Debug)]
struct DaemonInner {
    fsm: CachefilesDemandState,
    /// Registered `.erofs` backings keyed by `fsid` (e.g. `erofs-<digest16>.blob`).
    backings_by_fsid: BTreeMap<String, ErofsBackingSource>,
    /// Active kernel `object_id -> fsid` bindings.
    object_fsids: BTreeMap<u32, String>,
    stats: CachefilesDaemonStats,
}

/// Lightweight Rust `cachefiles` on-demand daemon backed by pure FVDD
/// [`CachefilesDemandFsm`] and `mabox-storage` [`ErofsBackingSource`]
/// (`RootfsChunkIndex` + `#85` peer cache).
///
/// Only wakes user space on kernel cache misses (`CACHEFILES_OP_READ`);
/// all subsequent hits run 100% in-kernel out of the shared host Page Cache.
#[derive(Debug)]
pub struct CachefilesDemandDaemon {
    cache_dir: PathBuf,
    tag: String,
    transport: Arc<dyn CachefilesTransport>,
    inner: Mutex<DaemonInner>,
}

impl CachefilesDemandDaemon {
    /// Creates a detached [`CachefilesDemandDaemon`] targeting `cache_dir` and `tag`.
    #[must_use]
    pub fn new(
        cache_dir: impl Into<PathBuf>,
        tag: impl Into<String>,
        transport: Arc<dyn CachefilesTransport>,
    ) -> Self {
        Self {
            cache_dir: cache_dir.into(),
            tag: tag.into(),
            transport,
            inner: Mutex::new(DaemonInner {
                fsm: CachefilesDemandState::detached(),
                backings_by_fsid: BTreeMap::new(),
                object_fsids: BTreeMap::new(),
                stats: CachefilesDaemonStats::default(),
            }),
        }
    }

    /// Registers an [`ErofsBackingSource`] under `fsid` so incoming kernel
    /// `CACHEFILES_OP_OPEN` messages for that `fsid` resolve deterministically.
    pub fn register_backing(&self, fsid: impl Into<String>, backing: ErofsBackingSource) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .backings_by_fsid
            .insert(fsid.into(), backing);
    }

    /// Binds the daemon in `ondemand` mode (`dir` / `tag` / `bind ondemand`).
    ///
    /// # Errors
    ///
    /// Returns an error string if already bound/closed or control writes fail.
    pub fn bind(&self) -> Result<(), String> {
        let effects = {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let outcome = CachefilesDemandFsm::step(&guard.fsm, &CachefilesDemandEvent::BindDaemon)
                .map_err(|err| format!("CachefilesDemandFsm bind rejected: {err:?}"))?;
            mabox_core::invariant!(CachefilesDemandFsm::check_invariants(&outcome.state).is_ok());
            guard.fsm = outcome.state;
            outcome.effects
        };
        for effect in effects {
            if effect == CachefilesDemandEffect::SendBindOndemand {
                fs::create_dir_all(&self.cache_dir)
                    .map_err(|err| format!("create cachefiles dir: {err}"))?;
                for cmd in format_cachefiles_bind_commands(&self.cache_dir, &self.tag) {
                    self.transport.write_control(&cmd)?;
                }
            }
        }
        Ok(())
    }

    /// Processes one decoded kernel [`CachefilesRequest`] (`OPEN`, `READ`, or
    /// `CLOSE`) strictly through [`CachefilesDemandFsm`].
    ///
    /// # Errors
    ///
    /// Returns an error string on protocol violation or transport I/O failure.
    #[allow(clippy::too_many_lines)]
    pub fn handle_request(&self, req: &CachefilesRequest) -> Result<(), String> {
        match req {
            CachefilesRequest::Open {
                msg_id,
                object_id,
                anon_fd,
                volume_key,
                cookie_key,
                ..
            } => {
                let matched_fsid = {
                    let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    resolve_fsid_from_open(&guard.backings_by_fsid, volume_key, cookie_key)
                };
                let known_backing = matched_fsid.is_some();
                let (open_effects, backing_size) = {
                    let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    let outcome = CachefilesDemandFsm::step(
                        &guard.fsm,
                        &CachefilesDemandEvent::KernelOpen {
                            msg_id: *msg_id,
                            object_id: *object_id,
                            anon_fd: *anon_fd,
                            known_backing,
                        },
                    )
                    .map_err(|err| format!("CachefilesDemandFsm KernelOpen rejected: {err:?}"))?;
                    mabox_core::invariant!(
                        CachefilesDemandFsm::check_invariants(&outcome.state).is_ok()
                    );
                    guard.fsm = outcome.state;
                    let size = if let Some(fsid) = matched_fsid {
                        let sz = guard
                            .backings_by_fsid
                            .get(&fsid)
                            .map_or(0, ErofsBackingSource::size_bytes);
                        guard.object_fsids.insert(*object_id, fsid);
                        Some(sz)
                    } else {
                        guard.stats.opens_rejected += 1;
                        None
                    };
                    (outcome.effects, size)
                };

                for effect in open_effects {
                    match effect {
                        CachefilesDemandEffect::PrepareBacking { msg_id, .. } => {
                            let ev = match backing_size {
                                Some(sz) if sz > 0 => CachefilesDemandEvent::CompleteOpen {
                                    msg_id,
                                    size_bytes: sz,
                                },
                                _ => CachefilesDemandEvent::RejectOpen { msg_id },
                            };
                            let reply_effects = {
                                let mut guard =
                                    self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                                let outcome =
                                    CachefilesDemandFsm::step(&guard.fsm, &ev).map_err(|err| {
                                        format!("CachefilesDemandFsm CompleteOpen failed: {err:?}")
                                    })?;
                                mabox_core::invariant!(
                                    CachefilesDemandFsm::check_invariants(&outcome.state).is_ok()
                                );
                                guard.fsm = outcome.state;
                                if matches!(ev, CachefilesDemandEvent::CompleteOpen { .. }) {
                                    guard.stats.opens_served += 1;
                                } else {
                                    guard.stats.opens_rejected += 1;
                                    guard.object_fsids.remove(object_id);
                                }
                                guard.stats.active_objects = guard.fsm.objects.len();
                                outcome.effects
                            };
                            self.execute_effects(&reply_effects)?;
                        }
                        other => self.execute_effects(&[other])?,
                    }
                }
                Ok(())
            }
            CachefilesRequest::Read {
                msg_id,
                object_id,
                offset,
                len,
            } => {
                let (effects, backing_opt) = {
                    let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    let outcome = CachefilesDemandFsm::step(
                        &guard.fsm,
                        &CachefilesDemandEvent::KernelRead {
                            msg_id: *msg_id,
                            object_id: *object_id,
                            offset: *offset,
                            len: *len,
                        },
                    )
                    .map_err(|err| format!("CachefilesDemandFsm KernelRead rejected: {err:?}"))?;
                    mabox_core::invariant!(
                        CachefilesDemandFsm::check_invariants(&outcome.state).is_ok()
                    );
                    guard.fsm = outcome.state;
                    let backing = guard
                        .object_fsids
                        .get(object_id)
                        .and_then(|fsid| guard.backings_by_fsid.get(fsid))
                        .cloned();
                    (outcome.effects, backing)
                };

                for effect in effects {
                    if let CachefilesDemandEffect::HydrateRange {
                        msg_id,
                        object_id,
                        anon_fd,
                        offset,
                        len,
                    } = effect
                    {
                        let hydrate_res = (|| -> Result<u64, String> {
                            let backing = backing_opt.as_ref().ok_or_else(|| {
                                format!("missing backing for cachefiles object {object_id}")
                            })?;
                            let len_usize = usize::try_from(len)
                                .map_err(|_| "read len exceeds host usize".to_owned())?;
                            let mut buf = vec![0_u8; len_usize];
                            backing.read_exact_at(offset, &mut buf)?;
                            self.transport
                                .write_backing_at(object_id, anon_fd, offset, &buf)?;
                            Ok(len)
                        })();

                        let (done_effects, failed_err) = {
                            let mut guard =
                                self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                            match hydrate_res {
                                Ok(bytes) => {
                                    let outcome = CachefilesDemandFsm::step(
                                        &guard.fsm,
                                        &CachefilesDemandEvent::CompleteRead { msg_id },
                                    )
                                    .map_err(|err| {
                                        format!("CachefilesDemandFsm CompleteRead failed: {err:?}")
                                    })?;
                                    mabox_core::invariant!(
                                        CachefilesDemandFsm::check_invariants(&outcome.state)
                                            .is_ok()
                                    );
                                    guard.fsm = outcome.state;
                                    guard.stats.reads_served += 1;
                                    guard.stats.bytes_hydrated_on_miss =
                                        guard.stats.bytes_hydrated_on_miss.saturating_add(bytes);
                                    (outcome.effects, None)
                                }
                                Err(err_msg) => {
                                    let outcome = CachefilesDemandFsm::step(
                                        &guard.fsm,
                                        &CachefilesDemandEvent::FailRead { msg_id },
                                    )
                                    .map_err(|err| {
                                        format!("CachefilesDemandFsm FailRead failed: {err:?}")
                                    })?;
                                    mabox_core::invariant!(
                                        CachefilesDemandFsm::check_invariants(&outcome.state)
                                            .is_ok()
                                    );
                                    guard.fsm = outcome.state;
                                    guard.stats.reads_failed += 1;
                                    (outcome.effects, Some(err_msg))
                                }
                            }
                        };
                        self.execute_effects(&done_effects)?;
                        if let Some(err_msg) = failed_err {
                            return Err(err_msg);
                        }
                    } else {
                        self.execute_effects(&[effect])?;
                    }
                }
                Ok(())
            }
            CachefilesRequest::Close { object_id, .. } => {
                let effects = {
                    let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    let outcome = CachefilesDemandFsm::step(
                        &guard.fsm,
                        &CachefilesDemandEvent::KernelClose {
                            object_id: *object_id,
                        },
                    )
                    .map_err(|err| format!("CachefilesDemandFsm KernelClose rejected: {err:?}"))?;
                    mabox_core::invariant!(
                        CachefilesDemandFsm::check_invariants(&outcome.state).is_ok()
                    );
                    guard.fsm = outcome.state;
                    guard.object_fsids.remove(object_id);
                    guard.stats.closes_handled += 1;
                    guard.stats.active_objects = guard.fsm.objects.len();
                    outcome.effects
                };
                self.execute_effects(&effects)
            }
        }
    }

    /// Gracefully shuts down the daemon, failing any pending reads and closing
    /// every open kernel anonymous fd.
    pub fn shutdown(&self) {
        let effects = {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let Ok(outcome) =
                CachefilesDemandFsm::step(&guard.fsm, &CachefilesDemandEvent::ShutdownDaemon)
            else {
                return;
            };
            mabox_core::invariant!(CachefilesDemandFsm::check_invariants(&outcome.state).is_ok());
            guard.fsm = outcome.state;
            guard.object_fsids.clear();
            guard.stats.active_objects = 0;
            outcome.effects
        };
        let _ = self.execute_effects(&effects);
    }

    /// Returns a snapshot of daemon miss/hydration/open/close counters.
    #[must_use]
    pub fn stats(&self) -> CachefilesDaemonStats {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .stats
    }

    fn execute_effects(&self, effects: &[CachefilesDemandEffect]) -> Result<(), String> {
        for effect in effects {
            match *effect {
                CachefilesDemandEffect::SendBindOndemand
                | CachefilesDemandEffect::PrepareBacking { .. }
                | CachefilesDemandEffect::HydrateRange { .. } => {}
                CachefilesDemandEffect::SendCopenOk { msg_id, size_bytes } => {
                    let reply = format_cachefiles_copen_reply(msg_id, Ok(size_bytes));
                    self.transport.write_control(&reply)?;
                }
                CachefilesDemandEffect::SendCopenErr { msg_id } => {
                    // ENOENT = 2
                    let reply = format_cachefiles_copen_reply(msg_id, Err(2));
                    let _ = self.transport.write_control(&reply);
                }
                CachefilesDemandEffect::SendCreadAck {
                    msg_id,
                    object_id,
                    anon_fd,
                } => {
                    self.transport
                        .finish_read(object_id, anon_fd, msg_id, true)?;
                }
                CachefilesDemandEffect::SendCreadErr {
                    msg_id,
                    object_id,
                    anon_fd,
                } => {
                    let _ = self
                        .transport
                        .finish_read(object_id, anon_fd, msg_id, false);
                }
                CachefilesDemandEffect::CloseAnonFd { object_id, anon_fd } => {
                    self.transport.close_anon_fd(object_id, anon_fd);
                }
                CachefilesDemandEffect::CloseDevice => {
                    self.transport.close_device();
                }
            }
        }
        Ok(())
    }
}

fn resolve_fsid_from_open(
    backings: &BTreeMap<String, ErofsBackingSource>,
    volume_key: &str,
    cookie_key: &[u8],
) -> Option<String> {
    if let Ok(cookie_str) = std::str::from_utf8(cookie_key) {
        let trimmed = cookie_str.trim_end_matches('\0');
        if backings.contains_key(trimmed) {
            return Some(trimmed.to_owned());
        }
    }
    // Linux EROFS formats volume_key as `"erofs,<domain_id>"` or `"erofs,<fsid>"`.
    let trimmed_vol = volume_key.trim_end_matches('\0');
    if backings.contains_key(trimmed_vol) {
        return Some(trimmed_vol.to_owned());
    }
    if let Some((_, suffix)) = trimmed_vol.rsplit_once(',')
        && backings.contains_key(suffix)
    {
        return Some(suffix.to_owned());
    }
    None
}

// ---------------------------------------------------------------------------
// 5. Shared Read-Only EROFS Lowerdir Lease Manager (L1 crun)
// ---------------------------------------------------------------------------

/// Pure Linux kernel EROFS mount plan selected from the backing source.
#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum LinuxErofsMountPlan<'a> {
    /// Complete local `.erofs` file mounted read-only via kernel loop device
    /// (`mount -t erofs -o ro,loop <path> <lower_dir>`), requiring only
    /// `CONFIG_EROFS_FS` with zero `/dev/cachefiles` daemon round-trips.
    LoopFile { path: &'a Path },
    /// Lazy remote/chunked `.erofs` mounted via `EROFS over fscache (ondemand)`
    /// (`mount -t erofs -o ro,fsid=<fsid>,domain_id=<domain> none <lower_dir>`).
    FscacheDomain { opts: String },
}

/// Selects the strictly superior Linux kernel EROFS mount mechanism for `backing`.
#[cfg(any(target_os = "linux", test))]
#[must_use]
pub(crate) fn select_linux_erofs_mount_plan<'a>(
    backing: &'a ErofsBackingSource,
    fsid: &str,
    domain_id: &str,
) -> LinuxErofsMountPlan<'a> {
    match backing {
        ErofsBackingSource::LocalFile { path, .. } => LinuxErofsMountPlan::LoopFile { path },
        ErofsBackingSource::LazyChunked { .. } => LinuxErofsMountPlan::FscacheDomain {
            opts: format!("fsid={fsid},domain_id={domain_id}"),
        },
    }
}

/// Mount execution strategy for [`SharedErofsMountManager`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ErofsMountMode {
    /// Production Linux kernel `mount -t erofs none -o fsid=<fsid>,domain_id=<domain>`
    /// (with `umount -l` teardown when the final sandbox releases its lease).
    #[default]
    LinuxKernelFscache,
    /// Deterministic cross-platform simulated shared mount that materializes the
    /// verified EROFS tree once into the shared read-only mount directory so
    /// co-located containers share one immutable lowerdir on macOS/CI hosts.
    SimulatedSharedDir,
}

/// Active shared read-only EROFS mount lease held by one `crun` sandbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedErofsLease {
    pub digest: String,
    pub fsid: String,
    pub lower_dir: PathBuf,
    pub reused_existing_mount: bool,
}

#[derive(Debug)]
struct SharedMountEntry {
    fsm: ErofsDomainLeaseState,
    fsid: String,
    lower_dir: PathBuf,
}

/// Node-wide shared read-only EROFS `fscache` lowerdir coordinator for L1 `crun`.
///
/// Enforces single shared mount & single host kernel Page Cache across any
/// number of co-located containers backed by the same `.erofs` digest via the
/// pure FVDD [`ErofsDomainLeaseFsm`] (`INV-S14`).
#[derive(Debug)]
pub struct SharedErofsMountManager {
    mount_root: PathBuf,
    domain_id: String,
    mode: ErofsMountMode,
    daemon: Option<Arc<CachefilesDemandDaemon>>,
    entries: Mutex<BTreeMap<String, SharedMountEntry>>,
    mounts_performed: Mutex<u64>,
    reuses_served: Mutex<u64>,
    unmounts_performed: Mutex<u64>,
}

/// Counters proving shared mount reuse across co-located L1 `crun` containers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SharedErofsMountStats {
    pub mounts_performed: u64,
    pub reuses_served: u64,
    pub unmounts_performed: u64,
    pub active_domains: usize,
}

type SharedErofsMgrMap = BTreeMap<(PathBuf, String), Weak<SharedErofsMountManager>>;
static SHARED_LINUX_EROFS_MANAGERS: OnceLock<Mutex<SharedErofsMgrMap>> = OnceLock::new();

impl SharedErofsMountManager {
    /// Returns a process-wide shared [`SharedErofsMountManager`] keyed by
    /// `(mount_root, domain_id)` for [`ErofsMountMode::LinuxKernelFscache`] so
    /// multi-shard `CrunRuntime` workers share a single kernel EROFS mount
    /// refcount per digest instead of double-mounting or prematurely unmounting
    /// a lowerdir still used by a sibling shard.
    ///
    /// [`ErofsMountMode::SimulatedSharedDir`] always returns an isolated
    /// manager for unit tests.
    #[must_use]
    pub fn shared_or_new(
        mount_root: impl Into<PathBuf>,
        domain_id: impl Into<String>,
        mode: ErofsMountMode,
        daemon: Option<Arc<CachefilesDemandDaemon>>,
    ) -> Arc<Self> {
        let mount_root = mount_root.into();
        let domain_id = domain_id.into();
        if mode != ErofsMountMode::LinuxKernelFscache {
            return Arc::new(Self::new(mount_root, domain_id, mode, daemon));
        }
        let key = (mount_root.clone(), domain_id.clone());
        let registry = SHARED_LINUX_EROFS_MANAGERS.get_or_init(|| Mutex::new(BTreeMap::new()));
        let mut guard = registry.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard.get(&key).and_then(Weak::upgrade) {
            return existing;
        }
        let mgr = Arc::new(Self::new(mount_root, domain_id, mode, daemon));
        guard.insert(key, Arc::downgrade(&mgr));
        mgr
    }

    /// Creates a new shared EROFS mount manager rooted at `mount_root`.
    #[must_use]
    pub fn new(
        mount_root: impl Into<PathBuf>,
        domain_id: impl Into<String>,
        mode: ErofsMountMode,
        daemon: Option<Arc<CachefilesDemandDaemon>>,
    ) -> Self {
        Self {
            mount_root: mount_root.into(),
            domain_id: domain_id.into(),
            mode,
            daemon,
            entries: Mutex::new(BTreeMap::new()),
            mounts_performed: Mutex::new(0),
            reuses_served: Mutex::new(0),
            unmounts_performed: Mutex::new(0),
        }
    }

    /// Computes the canonical EROFS `fscache` `fsid` for a SHA-256 hex `digest`.
    #[must_use]
    pub fn fsid_for_digest(digest: &str) -> String {
        let short = &digest[..digest.len().min(24)];
        format!("mabox-{short}.erofs")
    }

    /// Acquires (or reuses) the shared read-only EROFS `lowerdir` mount for
    /// `digest`, keeping the host kernel Page Cache shared across all co-located
    /// containers.
    ///
    /// # Errors
    ///
    /// Returns an error string if mounting the EROFS domain fails.
    pub fn acquire(
        &self,
        digest: &str,
        backing: &ErofsBackingSource,
    ) -> Result<SharedErofsLease, String> {
        let fsid = Self::fsid_for_digest(digest);

        // Fast path: reuse an already-mounted shared domain via ErofsDomainLeaseFsm::AcquireReuse.
        {
            let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = guard.get_mut(digest)
                && entry.fsm.active_sandboxes > 0
            {
                let outcome =
                    ErofsDomainLeaseFsm::step(&entry.fsm, &ErofsDomainLeaseEvent::AcquireReuse)
                        .map_err(|err| {
                            format!("ErofsDomainLeaseFsm AcquireReuse failed: {err:?}")
                        })?;
                mabox_core::invariant!(
                    ErofsDomainLeaseFsm::check_invariants(&outcome.state).is_ok()
                );
                entry.fsm = outcome.state;
                *self
                    .reuses_served
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) += 1;
                return Ok(SharedErofsLease {
                    digest: digest.to_owned(),
                    fsid: entry.fsid.clone(),
                    lower_dir: entry.lower_dir.clone(),
                    reused_existing_mount: true,
                });
            }
        }

        // Slow path: prepare shared read-only EROFS mount point outside table lock.
        let lower_dir = self.mount_root.join(digest).join("lower");
        fs::create_dir_all(&lower_dir).map_err(|err| {
            format!(
                "create shared EROFS mount dir {}: {err}",
                lower_dir.display()
            )
        })?;

        if let Some(daemon) = &self.daemon {
            daemon.register_backing(fsid.clone(), backing.clone());
        }

        self.mount_shared_erofs(&fsid, backing, &lower_dir)?;

        // Commit mount under table lock via ErofsDomainLeaseFsm::AcquireCommitted.
        let (reused, final_lower) = {
            let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = guard
                .entry(digest.to_owned())
                .or_insert_with(|| SharedMountEntry {
                    fsm: ErofsDomainLeaseState::idle(),
                    fsid: fsid.clone(),
                    lower_dir: lower_dir.clone(),
                });
            let outcome =
                ErofsDomainLeaseFsm::step(&entry.fsm, &ErofsDomainLeaseEvent::AcquireCommitted)
                    .map_err(|err| {
                        format!("ErofsDomainLeaseFsm AcquireCommitted failed: {err:?}")
                    })?;
            mabox_core::invariant!(ErofsDomainLeaseFsm::check_invariants(&outcome.state).is_ok());
            entry.fsm = outcome.state;
            let duplicate = outcome
                .effects
                .contains(&ErofsDomainLeaseEffect::UnmountDuplicateKeepPins);
            if duplicate {
                *self
                    .reuses_served
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) += 1;
            } else {
                *self
                    .mounts_performed
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) += 1;
            }
            (duplicate, entry.lower_dir.clone())
        };

        Ok(SharedErofsLease {
            digest: digest.to_owned(),
            fsid,
            lower_dir: final_lower,
            reused_existing_mount: reused,
        })
    }

    /// Releases one sandbox lease on `digest`, unmounting the shared EROFS
    /// lowerdir ONLY when `active_sandboxes` reaches `0`.
    pub fn release(&self, digest: &str) {
        let unmount_path = {
            let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = guard.get_mut(digest) else {
                return;
            };
            let Ok(outcome) =
                ErofsDomainLeaseFsm::step(&entry.fsm, &ErofsDomainLeaseEvent::ReleaseLease)
            else {
                return;
            };
            mabox_core::invariant!(ErofsDomainLeaseFsm::check_invariants(&outcome.state).is_ok());
            entry.fsm = outcome.state;
            let should_unmount = outcome
                .effects
                .contains(&ErofsDomainLeaseEffect::UnmountSharedAndUnpinCas);
            if should_unmount {
                let path = entry.lower_dir.clone();
                guard.remove(digest);
                Some(path)
            } else {
                None
            }
        };

        if let Some(lower_dir) = unmount_path {
            self.unmount_shared_erofs(&lower_dir);
            *self
                .unmounts_performed
                .lock()
                .unwrap_or_else(PoisonError::into_inner) += 1;
        }
    }

    /// Returns active sandbox lease count for `digest`.
    #[must_use]
    pub fn active_leases(&self, digest: &str) -> u32 {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(digest)
            .map_or(0, |e| e.fsm.active_sandboxes)
    }

    /// Returns cumulative shared mount/reuse/unmount counters.
    #[must_use]
    pub fn stats(&self) -> SharedErofsMountStats {
        let active_domains = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        SharedErofsMountStats {
            mounts_performed: *self
                .mounts_performed
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            reuses_served: *self
                .reuses_served
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            unmounts_performed: *self
                .unmounts_performed
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            active_domains,
        }
    }

    fn mount_shared_erofs(
        &self,
        fsid: &str,
        backing: &ErofsBackingSource,
        lower_dir: &Path,
    ) -> Result<(), String> {
        match self.mode {
            ErofsMountMode::LinuxKernelFscache => {
                #[cfg(target_os = "linux")]
                {
                    match select_linux_erofs_mount_plan(backing, fsid, &self.domain_id) {
                        LinuxErofsMountPlan::LoopFile { path } => {
                            let output = std::process::Command::new("mount")
                                .args(["-t", "erofs", "-o", "ro,loop"])
                                .arg(path)
                                .arg(lower_dir)
                                .output()
                                .map_err(|err| {
                                    format!("spawn mount -t erofs -o ro,loop failed: {err}")
                                })?;
                            if !output.status.success() {
                                let stderr = String::from_utf8_lossy(&output.stderr);
                                return Err(format!(
                                    "mount -t erofs -o ro,loop {} {} failed (status={}): {}",
                                    path.display(),
                                    lower_dir.display(),
                                    output.status,
                                    stderr.trim()
                                ));
                            }
                            Ok(())
                        }
                        LinuxErofsMountPlan::FscacheDomain { opts } => {
                            nix::mount::mount(
                                Some("none"),
                                lower_dir,
                                Some("erofs"),
                                nix::mount::MsFlags::MS_RDONLY,
                                Some(opts.as_str()),
                            )
                            .map_err(|err| format!("mount -t erofs -o ro,{opts} failed: {err}"))?;
                            Ok(())
                        }
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (fsid, backing, lower_dir, &self.domain_id);
                    Err("kernel EROFS mount requires Linux >= 5.19".to_owned())
                }
            }
            ErofsMountMode::SimulatedSharedDir => {
                // Materialize the verified EROFS image once into the shared lowerdir
                // so co-located test containers share one read-only lowerdir without
                // privileged kernel mounts.
                let marker = lower_dir.join(".mabox-erofs-mounted");
                if !marker.is_file() {
                    let size = usize::try_from(backing.size_bytes())
                        .map_err(|_| "simulated EROFS image exceeds usize".to_owned())?;
                    let mut raw = vec![0_u8; size];
                    backing.read_exact_at(0, &mut raw)?;
                    let reader = mabox_oci::ErofsImageReader::from_bytes(&raw)
                        .map_err(|err| format!("invalid EROFS image in simulated mount: {err}"))?;
                    extract_erofs_to_dir(&reader, lower_dir)?;
                    fs::write(&marker, format!("fsid={fsid}\ndomain={}\n", self.domain_id))
                        .map_err(|err| format!("write simulated EROFS marker: {err}"))?;
                }
                Ok(())
            }
        }
    }

    fn unmount_shared_erofs(&self, lower_dir: &Path) {
        match self.mode {
            ErofsMountMode::LinuxKernelFscache => {
                #[cfg(target_os = "linux")]
                {
                    let _ = nix::mount::umount2(lower_dir, nix::mount::MntFlags::MNT_DETACH);
                }
                #[cfg(not(target_os = "linux"))]
                let _ = lower_dir;
            }
            ErofsMountMode::SimulatedSharedDir => {
                let _ = fs::remove_dir_all(lower_dir);
            }
        }
    }
}

pub(crate) fn extract_erofs_to_dir(
    reader: &mabox_oci::ErofsImageReader<'_>,
    dest_dir: &Path,
) -> Result<(), String> {
    fs::create_dir_all(dest_dir)
        .map_err(|err| format!("create dir {}: {err}", dest_dir.display()))?;
    let root_nid = u64::from(reader.superblock().root_nid);
    let mut stack = vec![(root_nid, dest_dir.to_path_buf())];
    while let Some((dir_nid, host_dir)) = stack.pop() {
        let dir_inode = reader
            .read_inode(dir_nid)
            .map_err(|err| format!("read EROFS dir inode {dir_nid}: {err}"))?;
        let entries = reader
            .read_dir_entries(&dir_inode)
            .map_err(|err| format!("read EROFS dirents {dir_nid}: {err}"))?;
        for entry in entries {
            if entry.name == b"." || entry.name == b".." {
                continue;
            }
            let name = String::from_utf8_lossy(&entry.name).into_owned();
            let target_path = host_dir.join(&name);
            let child = reader
                .read_inode(entry.nid)
                .map_err(|err| format!("read EROFS child inode {}: {err}", entry.nid))?;
            if child.is_dir() {
                fs::create_dir_all(&target_path)
                    .map_err(|err| format!("mkdir {}: {err}", target_path.display()))?;
                stack.push((entry.nid, target_path));
            } else if child.is_file() {
                let data = reader
                    .read_inode_data(&child)
                    .map_err(|err| format!("read EROFS file {}: {err}", entry.nid))?;
                fs::write(&target_path, data)
                    .map_err(|err| format!("write {}: {err}", target_path.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(
                        &target_path,
                        fs::Permissions::from_mode(u32::from(child.permissions())),
                    );
                }
            } else if child.is_symlink() {
                #[cfg(unix)]
                {
                    let link_target = reader
                        .read_inode_data(&child)
                        .map_err(|err| format!("read EROFS symlink {}: {err}", entry.nid))?;
                    let link_str = String::from_utf8_lossy(link_target).into_owned();
                    let _ = fs::remove_file(&target_path);
                    let _ = std::os::unix::fs::symlink(link_str, &target_path);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mabox_oci::{ErofsPackOptions, pack_erofs_rootfs};
    use mabox_storage::{
        ArtifactBackend, FilesystemObjectStore, LayerStoreConfig, ObjectArtifactBackend,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mabox-erofs-fscache-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn probe_erofs_fscache_evaluator_checks_kernel_version_fs_ondemand_and_device() {
        assert_eq!(
            parse_linux_kernel_major_minor("5.19.0-42-generic"),
            Some((5, 19))
        );
        assert_eq!(
            parse_linux_kernel_major_minor("6.8.12-cloud-amd64"),
            Some((6, 8))
        );
        assert_eq!(parse_linux_kernel_major_minor("invalid"), None);

        // Ubuntu 22.04 LTS kernel 5.15 (< 5.19) with `erofs` registered -> fscache on-demand
        // reports KernelTooOld, while local loopback EROFS + overlayfs IS first-class (#293).
        let ubuntu22 = evaluate_erofs_fscache_probe(
            "5.15.0-101-generic",
            "nodev\toverlay\n\terofs\n",
            Some("CONFIG_EROFS_FS=m\n"),
            false,
            false,
        );
        assert!(!ubuntu22.supported());
        assert!(ubuntu22.supports_local_erofs());
        assert_eq!(ubuntu22.readiness, ErofsFscacheReadiness::KernelTooOld);
        assert_eq!(
            ubuntu22.crun_storage_mode(true),
            CrunRootfsStorageMode::ErofsLoopbackOverlay
        );
        assert_eq!(
            ubuntu22.crun_storage_mode(true).as_str(),
            "erofs-loopback+overlayfs"
        );

        // Ubuntu 22.04 LTS kernel 5.15 with unloaded loadable module (`CONFIG_EROFS_FS=m`,
        // not yet in /proc/filesystems) also detects local loopback EROFS readiness.
        let ubuntu22_module = evaluate_erofs_fscache_probe(
            "5.15.0-101-generic",
            "nodev\toverlay\n\text4\n",
            Some("CONFIG_EROFS_FS=m\n"),
            false,
            false,
        );
        assert!(!ubuntu22_module.supported());
        assert!(ubuntu22_module.supports_local_erofs());
        assert_eq!(
            ubuntu22_module.crun_storage_mode(true),
            CrunRootfsStorageMode::ErofsLoopbackOverlay
        );

        // Pre-5.4 kernel (staging EROFS) -> neither fscache nor local loopback supported.
        let ancient = evaluate_erofs_fscache_probe(
            "4.19.0-generic",
            "nodev\toverlay\n\terofs\n",
            None,
            false,
            false,
        );
        assert!(!ancient.supported());
        assert!(!ancient.supports_local_erofs());
        assert_eq!(ancient.readiness, ErofsFscacheReadiness::KernelTooOld);
        assert_eq!(
            ancient.crun_storage_mode(true),
            CrunRootfsStorageMode::Overlayfs
        );

        // Missing erofs in /proc/filesystems (and no CONFIG_EROFS_FS=y/m) -> ErofsFilesystemMissing.
        let no_fs = evaluate_erofs_fscache_probe(
            "6.6.0",
            "nodev\toverlay\n\text4\n",
            Some("CONFIG_EROFS_FS_ONDEMAND=y\n"),
            true,
            true,
        );
        assert!(!no_fs.supported());
        assert!(!no_fs.supports_local_erofs());
        assert_eq!(
            no_fs.readiness,
            ErofsFscacheReadiness::ErofsFilesystemMissing
        );
        assert_eq!(
            no_fs.crun_storage_mode(true),
            CrunRootfsStorageMode::Overlayfs
        );
        assert_eq!(
            no_fs.crun_storage_mode(false),
            CrunRootfsStorageMode::CowCopy
        );

        // CONFIG_EROFS_FS_ONDEMAND explicitly disabled (e.g., stock Ubuntu 24.04) ->
        // OndemandUnavailable, while local loop EROFS remains supported.
        let no_ondemand = evaluate_erofs_fscache_probe(
            "6.8.0-151-generic",
            "\terofs\n",
            Some("# CONFIG_EROFS_FS_ONDEMAND is not set\n"),
            true,
            true,
        );
        assert!(!no_ondemand.supported());
        assert!(no_ondemand.supports_local_erofs());
        assert_eq!(
            no_ondemand.readiness,
            ErofsFscacheReadiness::OndemandUnavailable
        );

        // Missing /dev/cachefiles -> CachefilesDeviceUnavailable, local loop EROFS still supported.
        let no_dev = evaluate_erofs_fscache_probe(
            "6.6.0",
            "\terofs\n",
            Some("CONFIG_EROFS_FS_ONDEMAND=y\n"),
            true,
            false,
        );
        assert!(!no_dev.supported());
        assert!(no_dev.supports_local_erofs());
        assert_eq!(
            no_dev.readiness,
            ErofsFscacheReadiness::CachefilesDeviceUnavailable
        );

        // Unsupported non-Linux OS -> neither ondemand nor local loop EROFS supported.
        let unsupported = ErofsFscacheCapabilities::default();
        assert_eq!(unsupported.readiness, ErofsFscacheReadiness::UnsupportedOs);
        assert!(!unsupported.supported());
        assert!(!unsupported.supports_local_erofs());

        // Exact 5.19 boundary -> Ready (kills `<` vs `<=` mutation on MIN_EROFS_FSCACHE_KERNEL).
        let ready_519 = evaluate_erofs_fscache_probe(
            "5.19.0",
            "\terofs\n",
            Some("CONFIG_EROFS_FS_ONDEMAND=y\n"),
            false,
            true,
        );
        assert_eq!(ready_519.readiness, ErofsFscacheReadiness::Ready);
        assert!(ready_519.supported());
        assert!(ready_519.supports_local_erofs());

        // All satisfied -> Ready (supports both ondemand and local loop EROFS).
        let ready = evaluate_erofs_fscache_probe(
            "6.6.14-cloud-amd64",
            "nodev\toverlay\n\terofs\n",
            Some("CONFIG_EROFS_FS_ONDEMAND=y\n"),
            false,
            true,
        );
        assert!(ready.supported());
        assert!(ready.supports_local_erofs());
        assert_eq!(ready.readiness, ErofsFscacheReadiness::Ready);
        assert_eq!(
            ready.crun_storage_mode(true),
            CrunRootfsStorageMode::ErofsFscacheOverlay
        );
        assert_eq!(ready.crun_storage_mode(true).as_str(), "erofs+fscache");
    }

    #[test]
    fn supplement_proc_filesystems_appends_erofs_only_when_absent_and_module_dir_exists() {
        let without_erofs = "nodev\toverlay\n\text4\n";
        assert_eq!(
            supplement_proc_filesystems_with_erofs_module(without_erofs, true),
            "nodev\toverlay\n\text4\n\terofs\n"
        );
        assert_eq!(
            supplement_proc_filesystems_with_erofs_module(without_erofs, false),
            without_erofs
        );

        let with_erofs = "nodev\toverlay\n\terofs\n";
        assert_eq!(
            supplement_proc_filesystems_with_erofs_module(with_erofs, true),
            with_erofs,
            "must not duplicate erofs entry when already registered"
        );
        assert_eq!(
            supplement_proc_filesystems_with_erofs_module(with_erofs, false),
            with_erofs
        );
    }

    #[test]
    fn probe_erofs_fscache_returns_populated_host_capabilities() {
        let caps = probe_erofs_fscache();
        assert!(
            caps.detail.is_some(),
            "probe_erofs_fscache must populate host diagnostic detail"
        );
        #[cfg(target_os = "linux")]
        assert_ne!(caps.readiness, ErofsFscacheReadiness::UnsupportedOs);
    }

    #[test]
    fn resolve_complete_cas_erofs_backing_falls_back_to_chunk_index_and_rejects_non_erofs() {
        let dir = temp_dir("complete-chunk-fallback");
        let src_rootfs = dir.join("src-rootfs");
        fs::create_dir_all(src_rootfs.join("bin")).expect("mkdir bin");
        fs::write(
            src_rootfs.join("bin/hello"),
            vec![b'H'; EROFS_BLOCK_SIZE * 2],
        )
        .expect("write hello");
        let erofs_path = dir.join("rootfs.erofs");
        pack_erofs_rootfs(&src_rootfs, &erofs_path, &ErofsPackOptions::default())
            .expect("pack erofs");
        let expected_erofs_bytes = fs::read(&erofs_path).expect("read packed erofs");
        assert!(
            expected_erofs_bytes.len() > EROFS_BLOCK_SIZE,
            "test EROFS image must span >1 block to test truncated cache rejection"
        );

        let non_erofs_path = dir.join("plain.bin");
        fs::write(&non_erofs_path, vec![0x5a_u8; EROFS_BLOCK_SIZE * 2]).expect("write non-erofs");

        let remote_root = dir.join("remote-oss");
        let remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(&remote_root),
        ));
        let store_pub = LayerStore::with_backend(
            dir.join("pub-cas"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        )
        .with_rootfs_chunk_min_bytes(4096);

        let erofs_ref = store_pub.put_file(&erofs_path).expect("put erofs");
        store_pub
            .build_and_publish_rootfs_chunk_index(&erofs_ref.digest)
            .expect("publish erofs chunks")
            .expect("erofs chunk index");

        let plain_ref = store_pub.put_file(&non_erofs_path).expect("put plain");
        store_pub
            .build_and_publish_rootfs_chunk_index(&plain_ref.digest)
            .expect("publish plain chunks")
            .expect("plain chunk index");

        // Remove only the monolithic blobs from the remote object store (keeping
        // the published `rootfs-chunks/...` index and compressed chunk blobs) so
        // `ensure_blob_local` fails and `resolve_complete_cas_erofs_backing`
        // exercises branch 3 (`open_lazy_rootfs`).
        for digest in [&erofs_ref.digest, &plain_ref.digest] {
            let hex = digest.as_str();
            let monolithic = remote_root
                .join("blobs/sha256")
                .join(&hex[..2])
                .join(&hex[2..]);
            fs::remove_file(&monolithic).expect("remove monolithic remote blob");
        }

        let store_cold = LayerStore::with_backend(
            dir.join("cold-cas"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        )
        .with_rootfs_chunk_min_bytes(4096);

        let cache_dir = dir.join("cold-cache");
        let resolved =
            resolve_complete_cas_erofs_backing(&store_cold, &cache_dir, &erofs_ref.digest)
                .expect("resolve chunk-only erofs")
                .expect("chunk-only erofs must be recognized");
        assert!(resolved.is_lazy_chunked());

        // Pre-seed a truncated `.complete` cache file carrying a valid block-0
        // EROFS superblock (`len != logical`); `prepare_complete_host_backing`
        // MUST reject the short cache entry and re-hydrate the full image.
        fs::create_dir_all(&cache_dir).expect("mkdir cold-cache");
        let complete_cache_path =
            cache_dir.join(format!("{}.erofs.complete", erofs_ref.digest.as_str()));
        fs::write(
            &complete_cache_path,
            &expected_erofs_bytes[..EROFS_BLOCK_SIZE],
        )
        .expect("seed truncated complete erofs cache");

        let hydrated = resolved
            .prepare_complete_host_backing()
            .expect("hydrate complete erofs");
        assert_eq!(hydrated, complete_cache_path);
        assert_eq!(
            fs::read(&hydrated).expect("read hydrated erofs"),
            expected_erofs_bytes
        );

        let non_erofs_resolved =
            resolve_complete_cas_erofs_backing(&store_cold, &cache_dir, &plain_ref.digest)
                .expect("resolve chunk-only non-erofs");
        assert!(
            non_erofs_resolved.is_none(),
            "non-EROFS chunked blob must return Ok(None)"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cachefiles_codec_round_trips_open_read_close_and_rejects_malformed() {
        let open = CachefilesRequest::Open {
            msg_id: 7,
            object_id: 42,
            anon_fd: 15,
            flags: 0,
            volume_key: "erofs,mabox-domain".to_owned(),
            cookie_key: b"mabox-abc123.erofs".to_vec(),
        };
        assert_eq!(
            decode_cachefiles_msg(&encode_cachefiles_msg(&open)),
            Ok(open)
        );

        let read = CachefilesRequest::Read {
            msg_id: 8,
            object_id: 42,
            offset: 4096,
            len: 262_144,
        };
        assert_eq!(
            decode_cachefiles_msg(&encode_cachefiles_msg(&read)),
            Ok(read)
        );

        let close = CachefilesRequest::Close {
            msg_id: 9,
            object_id: 42,
        };
        assert_eq!(
            decode_cachefiles_msg(&encode_cachefiles_msg(&close)),
            Ok(close)
        );

        assert!(decode_cachefiles_msg(&[0; 8]).is_err());
        // Unknown opcode rejected fail-closed.
        let mut bad_op = encode_cachefiles_msg(&CachefilesRequest::Close {
            msg_id: 1,
            object_id: 1,
        });
        bad_op[4..8].copy_from_slice(&99_u32.to_le_bytes());
        assert_eq!(
            decode_cachefiles_msg(&bad_op),
            Err(CachefilesCodecError::UnknownOpcode(99))
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cachefiles_daemon_hydrates_lazy_rootfs_chunk_index_on_miss_and_shares_mounts() {
        let dir = temp_dir("lazy-daemon");
        let src_rootfs = dir.join("src-rootfs");
        fs::create_dir_all(src_rootfs.join("app")).expect("mkdir app");
        // Create > 512 KiB of deterministic content so it spans multiple 256 KiB zstd chunks.
        let big_file: Vec<u8> = (0..600_000_u32).map(|i| ((i * 31) % 251) as u8).collect();
        fs::write(src_rootfs.join("app/weights.bin"), &big_file).expect("write weights");
        fs::write(src_rootfs.join("app/hello.py"), b"print('erofs-fscache')\n").expect("write py");

        let erofs_path = dir.join("rootfs.erofs");
        let packed = pack_erofs_rootfs(&src_rootfs, &erofs_path, &ErofsPackOptions::default())
            .expect("pack erofs");

        // Publish `.erofs` into Node 1 CAS + remote OSS + 256 KiB RootfsChunkIndex.
        let remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(dir.join("remote-oss")),
        ));
        let store_node1 = LayerStore::with_backend(
            dir.join("node1-cas"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        )
        .with_rootfs_chunk_min_bytes(4096);
        let blob_ref = store_node1.put_file(&erofs_path).expect("put erofs in CAS");
        let chunk_idx = store_node1
            .build_and_publish_rootfs_chunk_index(&blob_ref.digest)
            .expect("publish rootfs chunk index")
            .expect("chunk index created");
        assert!(chunk_idx.chunk_index.chunks.len() >= 2);

        // Cold Node 2 has NO local copy of the `.erofs` blob — resolves lazily via RootfsChunkIndex!
        let store_node2 = LayerStore::with_backend(
            dir.join("node2-cas"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        )
        .with_rootfs_chunk_min_bytes(4096);
        assert!(store_node2.local_object_path(&blob_ref.digest).is_none());

        let backing =
            resolve_cas_erofs_backing(&store_node2, &dir.join("node2-sparse"), &blob_ref.digest)
                .expect("resolve lazy erofs")
                .expect("detected EROFS");
        assert!(backing.is_lazy_chunked());
        assert_eq!(backing.size_bytes(), packed.size_bytes);

        let local_backing = ErofsBackingSource::LocalFile {
            path: erofs_path.clone(),
            digest: Some(blob_ref.digest.as_str().to_owned()),
            size_bytes: packed.size_bytes,
        };
        let caps_for = |readiness| ErofsFscacheCapabilities {
            readiness,
            local_erofs_supported: false,
            kernel_version: None,
            detail: None,
        };
        assert!(caps_for(ErofsFscacheReadiness::Ready).supports_backing(&local_backing));
        assert!(caps_for(ErofsFscacheReadiness::Ready).supports_backing(&backing));
        assert!(
            caps_for(ErofsFscacheReadiness::OndemandUnavailable).supports_backing(&local_backing)
        );
        assert!(!caps_for(ErofsFscacheReadiness::OndemandUnavailable).supports_backing(&backing));
        assert!(
            caps_for(ErofsFscacheReadiness::CachefilesDeviceUnavailable)
                .supports_backing(&local_backing)
        );
        assert!(
            !caps_for(ErofsFscacheReadiness::CachefilesDeviceUnavailable)
                .supports_backing(&backing)
        );
        assert!(
            !caps_for(ErofsFscacheReadiness::ErofsFilesystemMissing)
                .supports_backing(&local_backing)
        );
        assert!(!caps_for(ErofsFscacheReadiness::KernelTooOld).supports_backing(&local_backing));
        assert!(!caps_for(ErofsFscacheReadiness::UnsupportedOs).supports_backing(&local_backing));

        let fsid_check = SharedErofsMountManager::fsid_for_digest(blob_ref.digest.as_str());
        assert_eq!(
            select_linux_erofs_mount_plan(&local_backing, &fsid_check, "mabox-domain"),
            LinuxErofsMountPlan::LoopFile {
                path: erofs_path.as_path(),
            }
        );
        assert_eq!(
            select_linux_erofs_mount_plan(&backing, &fsid_check, "mabox-domain"),
            LinuxErofsMountPlan::FscacheDomain {
                opts: format!("fsid={fsid_check},domain_id=mabox-domain"),
            }
        );

        // Drive CachefilesDemandDaemon through bind -> OPEN -> READ miss -> CLOSE -> shutdown!
        let transport = Arc::new(InMemoryCachefilesTransport::new());
        let daemon = CachefilesDemandDaemon::new(
            dir.join("fscache"),
            "mabox-erofs",
            Arc::clone(&transport) as Arc<dyn CachefilesTransport>,
        );
        daemon.bind().expect("bind ondemand");
        let fsid = SharedErofsMountManager::fsid_for_digest(blob_ref.digest.as_str());
        daemon.register_backing(fsid.clone(), backing.clone());

        // Unknown cookie fails closed with -ENOENT and closes anon_fd.
        daemon
            .handle_request(&CachefilesRequest::Open {
                msg_id: 1,
                object_id: 10,
                anon_fd: 100,
                flags: 0,
                volume_key: "erofs,unknown".to_owned(),
                cookie_key: b"nonexistent.erofs".to_vec(),
            })
            .expect("unknown open rejected cleanly");
        assert!(transport.commands().iter().any(|c| c == "copen 1,-2"));
        assert!(transport.closed_fds().contains(&(10, 100)));

        // Known EROFS cookie opens cleanly with exact logical size.
        daemon
            .handle_request(&CachefilesRequest::Open {
                msg_id: 2,
                object_id: 11,
                anon_fd: 101,
                flags: 0,
                volume_key: "erofs,mabox-domain".to_owned(),
                cookie_key: fsid.as_bytes().to_vec(),
            })
            .expect("known open");
        assert!(
            transport
                .commands()
                .iter()
                .any(|c| c == &format!("copen 2,{}", packed.size_bytes))
        );

        // Kernel READ miss at offset 0 (4 KiB superblock) hydrates from RootfsChunkIndex!
        daemon
            .handle_request(&CachefilesRequest::Read {
                msg_id: 3,
                object_id: 11,
                offset: 0,
                len: EROFS_BLOCK_SIZE as u64,
            })
            .expect("read miss 0");
        let page0 = transport.hydrated_slice(11, 0).expect("page0 written");
        assert!(has_erofs_superblock_magic(&page0));
        assert!(transport.completed_reads().contains(&(11, 3, true)));

        // Out-of-bounds READ rejected fail-closed without panicking.
        assert!(
            daemon
                .handle_request(&CachefilesRequest::Read {
                    msg_id: 4,
                    object_id: 11,
                    offset: packed.size_bytes,
                    len: 4096,
                })
                .is_err()
        );

        // SharedErofsMountManager shares ONE mount across 2 co-located containers.
        let mgr = SharedErofsMountManager::new(
            dir.join("erofs-mounts"),
            "mabox-domain",
            ErofsMountMode::SimulatedSharedDir,
            None,
        );
        let l1 = mgr
            .acquire(blob_ref.digest.as_str(), &backing)
            .expect("acquire 1");
        assert!(!l1.reused_existing_mount);
        assert_eq!(mgr.active_leases(blob_ref.digest.as_str()), 1);

        let l2 = mgr
            .acquire(blob_ref.digest.as_str(), &backing)
            .expect("acquire 2");
        assert!(l2.reused_existing_mount);
        assert_eq!(l1.lower_dir, l2.lower_dir);
        assert_eq!(mgr.active_leases(blob_ref.digest.as_str()), 2);
        assert_eq!(
            fs::read(l2.lower_dir.join("app/hello.py")).expect("read shared lowerdir"),
            b"print('erofs-fscache')\n"
        );

        // Releasing container 1 keeps shared lowerdir alive for container 2!
        mgr.release(blob_ref.digest.as_str());
        assert_eq!(mgr.active_leases(blob_ref.digest.as_str()), 1);
        assert!(l2.lower_dir.join("app/hello.py").is_file());

        // Releasing container 2 cleanly unmounts the shared domain.
        mgr.release(blob_ref.digest.as_str());
        assert_eq!(mgr.active_leases(blob_ref.digest.as_str()), 0);
        let stats = mgr.stats();
        assert_eq!(stats.mounts_performed, 1);
        assert_eq!(stats.reuses_served, 1);
        assert_eq!(stats.unmounts_performed, 1);

        // Close object & shut down daemon cleanly.
        daemon
            .handle_request(&CachefilesRequest::Close {
                msg_id: 5,
                object_id: 11,
            })
            .expect("close");
        assert!(transport.closed_fds().contains(&(11, 101)));
        daemon.shutdown();
        assert!(transport.is_device_closed());
        let dstats = daemon.stats();
        assert_eq!(dstats.opens_served, 1);
        assert_eq!(dstats.opens_rejected, 1);
        assert_eq!(dstats.reads_served, 1);
        assert_eq!(dstats.closes_handled, 1);
        assert_eq!(dstats.active_objects, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn close_kernel_anon_fd_closes_owned_raw_fd_without_unsafe() {
        use std::os::fd::IntoRawFd;
        let file = File::open("/dev/null").expect("open /dev/null");
        let raw_fd = file.into_raw_fd();
        close_kernel_anon_fd(raw_fd);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_kernel_local_erofs_loop_mount_surfaces_error_on_invalid_image() {
        let dir = temp_dir("erofs-loop-mount-err");
        let mgr = SharedErofsMountManager::new(
            dir.join("mounts"),
            "mabox-test-domain",
            ErofsMountMode::LinuxKernelFscache,
            None,
        );
        let backing = ErofsBackingSource::LocalFile {
            path: dir.join("missing.erofs"),
            digest: Some("deadbeef".to_owned()),
            size_bytes: 4096,
        };
        let err = mgr
            .acquire("deadbeef", &backing)
            .expect_err("mounting missing local EROFS file must fail");
        assert!(
            err.contains("mount -t erofs -o ro,loop"),
            "expected loop mount error, got: {err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_erofs_mount_manager_reuses_instance_across_shards_and_expires_on_drop() {
        let dir = temp_dir("shared-mgr-shards");
        let root = dir.join("erofs-mounts");
        let m1 = SharedErofsMountManager::shared_or_new(
            &root,
            "mabox-crun-erofs",
            ErofsMountMode::LinuxKernelFscache,
            None,
        );
        let m2 = SharedErofsMountManager::shared_or_new(
            &root,
            "mabox-crun-erofs",
            ErofsMountMode::LinuxKernelFscache,
            None,
        );
        assert!(
            Arc::ptr_eq(&m1, &m2),
            "sibling shards sharing the same mount_root must share one SharedErofsMountManager"
        );
        let m_other = SharedErofsMountManager::shared_or_new(
            dir.join("other-mounts"),
            "mabox-crun-erofs",
            ErofsMountMode::LinuxKernelFscache,
            None,
        );
        assert!(!Arc::ptr_eq(&m1, &m_other));
        drop(m1);
        drop(m2);
        let m3 = SharedErofsMountManager::shared_or_new(
            &root,
            "mabox-crun-erofs",
            ErofsMountMode::LinuxKernelFscache,
            None,
        );
        assert_eq!(
            Arc::strong_count(&m3),
            1,
            "expired Weak entry must be replaced cleanly"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
