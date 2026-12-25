//! Host `/dev/fuse` mounter + Linux 6.9+ `FUSE_PASSTHROUGH` backing-fd binder
//! (ADR-015 §5.1).
//!
//! On Linux, mounts a [`crate::MaboxVfsEngine`] directly onto a host directory
//! via `/dev/fuse` with zero `libfuse` C dependency, automatically leveraging
//! Linux 6.9+ `FUSE_DEV_IOC_BACKING_OPEN` for cached read-only files and
//! gracefully falling back to normal FUSE reads on older kernels.
//!
//! On macOS and Windows, provides a safe cross-platform stub returning
//! [`VfsError::UnsupportedPlatform`] if a Linux host `/dev/fuse` mount is requested.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::VfsError;
use crate::engine::MaboxVfsEngine;
use crate::fuse_abi::{FuseNegotiatedCaps, FuseSessionStats};

/// Probe result describing host Linux `/dev/fuse` and `FUSE_PASSTHROUGH` readiness.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HostFuseCapabilities {
    pub dev_fuse_available: bool,
    pub passthrough_capable: bool,
    pub detail: String,
}

/// Probes host `/dev/fuse` availability (and Linux >= 6.9 `FUSE_PASSTHROUGH`
/// kernel + `CAP_SYS_ADMIN` readiness).
#[must_use]
pub fn probe_host_fuse_capabilities() -> HostFuseCapabilities {
    #[cfg(target_os = "linux")]
    {
        let dev_fuse_available = Path::new("/dev/fuse").exists();
        let kernel_release = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok();
        let proc_status = std::fs::read_to_string("/proc/self/status").ok();
        evaluate_host_fuse_capabilities(
            dev_fuse_available,
            kernel_release.as_deref(),
            proc_status.as_deref(),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        HostFuseCapabilities {
            dev_fuse_available: false,
            passthrough_capable: false,
            detail: "host /dev/fuse mounting requires Linux".to_owned(),
        }
    }
}

/// Pure evaluator combining `/dev/fuse`, kernel release, and `/proc/self/status`
/// into [`HostFuseCapabilities`].
#[must_use]
pub fn evaluate_host_fuse_capabilities(
    dev_fuse_available: bool,
    kernel_release: Option<&str>,
    proc_status: Option<&str>,
) -> HostFuseCapabilities {
    let kernel_ok = kernel_release.is_some_and(parse_kernel_release_supports_fuse_passthrough);
    let cap_sys_admin = proc_status.is_some_and(parse_proc_status_has_cap_sys_admin);
    let passthrough_capable = dev_fuse_available && kernel_ok && cap_sys_admin;
    let detail = if !dev_fuse_available {
        "/dev/fuse not found on host".to_owned()
    } else if passthrough_capable {
        "/dev/fuse ready (Linux 6.9+ FUSE_PASSTHROUGH available)".to_owned()
    } else if kernel_ok {
        "/dev/fuse ready (Linux 6.9+ kernel detected, CAP_SYS_ADMIN absent — standard FUSE fallback)"
            .to_owned()
    } else {
        "/dev/fuse ready (standard FUSE ABI 7.38+ without passthrough)".to_owned()
    };
    HostFuseCapabilities {
        dev_fuse_available,
        passthrough_capable,
        detail,
    }
}

/// Parses a Linux kernel release string (e.g. `"6.9.0-rc1"`, `"7.0.0-1022-gcp"`)
/// and returns `true` if `>= 6.9` (first upstream release with `FUSE_PASSTHROUGH`).
#[must_use]
pub fn parse_kernel_release_supports_fuse_passthrough(release: &str) -> bool {
    let mut nums = release
        .trim()
        .split(['.', '-', '+'])
        .filter_map(|part| part.parse::<u32>().ok());
    let (Some(major), Some(minor)) = (nums.next(), nums.next()) else {
        return false;
    };
    (major, minor) >= (6, 9)
}

/// Parses `/proc/self/status` and returns `true` when `CapEff` includes
/// `CAP_SYS_ADMIN` (bit 21, required by Linux `FUSE_DEV_IOC_BACKING_OPEN`).
#[must_use]
pub fn parse_proc_status_has_cap_sys_admin(status: &str) -> bool {
    const CAP_SYS_ADMIN_BIT: u64 = 1_u64 << 21;
    status.lines().any(|line| {
        line.strip_prefix("CapEff:")
            .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
            .is_some_and(|mask| (mask & CAP_SYS_ADMIN_BIT) != 0)
    })
}

/// Active host `/dev/fuse` mount handle serving one [`MaboxVfsEngine`].
///
/// Dropping the handle cleanly unmounts the host mountpoint (`MNT_DETACH`) and
/// terminates the FUSE dispatcher thread.
pub struct HostFuseMount {
    mountpoint: PathBuf,
    #[cfg(target_os = "linux")]
    session: Arc<crate::fuse_abi::FuseSession>,
    #[cfg(target_os = "linux")]
    stop: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(target_os = "linux")]
    worker: Option<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for HostFuseMount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostFuseMount")
            .field("mountpoint", &self.mountpoint)
            .finish_non_exhaustive()
    }
}

impl HostFuseMount {
    /// Mounts `engine` onto host directory `mountpoint` using pure-Rust `/dev/fuse`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::UnsupportedPlatform`] on non-Linux hosts or
    /// [`VfsError::Io`] if `/dev/fuse` cannot be opened or mounted.
    #[cfg(not(target_os = "linux"))]
    pub fn mount(
        _engine: Arc<MaboxVfsEngine>,
        mountpoint: impl Into<PathBuf>,
    ) -> Result<Self, VfsError> {
        let mountpoint = mountpoint.into();
        Err(VfsError::UnsupportedPlatform(format!(
            "host /dev/fuse mount at {} requires Linux",
            mountpoint.display()
        )))
    }

    /// Mounts `engine` onto host directory `mountpoint` using pure-Rust `/dev/fuse`
    /// with Linux 6.9+ `FUSE_PASSTHROUGH` backing-fd support when available.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::Io`] if `/dev/fuse` cannot be opened or `mount(2)` fails.
    #[cfg(target_os = "linux")]
    pub fn mount(
        engine: Arc<MaboxVfsEngine>,
        mountpoint: impl Into<PathBuf>,
    ) -> Result<Self, VfsError> {
        linux_impl::mount_host_fuse(engine, mountpoint.into())
    }

    /// Host directory path where this FUSE filesystem is mounted.
    #[must_use]
    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    /// Returns the FUSE capabilities negotiated with the Linux kernel during `FUSE_INIT`.
    #[must_use]
    pub fn negotiated_caps(&self) -> FuseNegotiatedCaps {
        #[cfg(target_os = "linux")]
        {
            self.session.negotiated_caps()
        }
        #[cfg(not(target_os = "linux"))]
        {
            FuseNegotiatedCaps::default()
        }
    }

    /// Returns live FUSE session passthrough and userspace-read counters.
    #[must_use]
    pub fn stats(&self) -> FuseSessionStats {
        #[cfg(target_os = "linux")]
        {
            self.session.stats()
        }
        #[cfg(not(target_os = "linux"))]
        {
            FuseSessionStats::default()
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for HostFuseMount {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(handle) = self.worker.take() {
            linux_impl::detach_unmount(&self.mountpoint);
            let _ = handle.join();
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::ffi::CString;
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use crate::VfsError;
    use crate::engine::MaboxVfsEngine;
    use crate::fuse_abi::{FUSE_MAX_WRITE_BYTES, FuseSession, PassthroughBinder};

    use super::{HostFuseMount, parse_kernel_release_supports_fuse_passthrough};

    /// Linux 6.9+ `struct fuse_backing_map` passed to `FUSE_DEV_IOC_BACKING_OPEN`.
    #[repr(C)]
    struct FuseBackingMap {
        fd: i32,
        flags: u32,
        padding: u64,
    }

    // `_IOW(229, 1, struct fuse_backing_map)` -> 0x4010_e501
    #[allow(
        clippy::cast_lossless,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss
    )]
    const FUSE_DEV_IOC_BACKING_OPEN: libc::Ioctl = 0x4010_e501_u32 as libc::Ioctl;
    // `_IOW(229, 2, u32)` -> 0x4004_e502
    #[allow(
        clippy::cast_lossless,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss
    )]
    const FUSE_DEV_IOC_BACKING_CLOSE: libc::Ioctl = 0x4004_e502_u32 as libc::Ioctl;

    struct LinuxPassthroughBinder {
        dev_fuse_fd: i32,
    }

    impl PassthroughBinder for LinuxPassthroughBinder {
        fn open_backing(&self, path: &Path) -> Option<i32> {
            let file = File::open(path).ok()?;
            let map = FuseBackingMap {
                fd: file.as_raw_fd(),
                flags: 0,
                padding: 0,
            };
            // SAFETY: `self.dev_fuse_fd` is an open `/dev/fuse` fd owned for the lifetime
            // of the worker thread, and `map` matches the Linux 6.9+ `fuse_backing_map` ABI.
            #[allow(unsafe_code)]
            let rc = unsafe {
                libc::ioctl(
                    self.dev_fuse_fd,
                    FUSE_DEV_IOC_BACKING_OPEN,
                    std::ptr::from_ref(&map),
                )
            };
            if rc > 0 { Some(rc) } else { None }
        }

        fn close_backing(&self, backing_id: i32) {
            let id = u32::try_from(backing_id).unwrap_or(0);
            if id == 0 {
                return;
            }
            // SAFETY: `self.dev_fuse_fd` is an open `/dev/fuse` fd and `id` is a valid backing ID.
            #[allow(unsafe_code)]
            let _ = unsafe {
                libc::ioctl(
                    self.dev_fuse_fd,
                    FUSE_DEV_IOC_BACKING_CLOSE,
                    std::ptr::from_ref(&id),
                )
            };
        }
    }

    pub(super) fn detach_unmount(mountpoint: &Path) {
        if let Ok(target) = CString::new(mountpoint.as_os_str().as_bytes()) {
            // SAFETY: `target` is a valid NUL-terminated path pointer.
            #[allow(unsafe_code)]
            let _ = unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) };
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn mount_host_fuse(
        engine: Arc<MaboxVfsEngine>,
        mountpoint: PathBuf,
    ) -> Result<HostFuseMount, VfsError> {
        fs::create_dir_all(&mountpoint)?;
        let dev_fuse = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/fuse")?;
        let raw_fd = dev_fuse.as_raw_fd();

        // SAFETY: `geteuid`/`getegid` have no preconditions.
        #[allow(unsafe_code)]
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };

        let source =
            CString::new("mabox-vfs").map_err(|err| VfsError::InvalidInput(err.to_string()))?;
        let target = CString::new(mountpoint.as_os_str().as_bytes())
            .map_err(|err| VfsError::InvalidInput(err.to_string()))?;
        let fstype = CString::new("fuse.mabox-vfs")
            .map_err(|err| VfsError::InvalidInput(err.to_string()))?;

        let mount_flags = libc::MS_NOSUID | libc::MS_NODEV;
        let opts_with_allow_other = CString::new(format!(
            "fd={raw_fd},rootmode=40000,user_id={uid},group_id={gid},allow_other,max_read={FUSE_MAX_WRITE_BYTES}"
        ))
        .map_err(|err| VfsError::InvalidInput(err.to_string()))?;

        // SAFETY: All CStrings are valid NUL-terminated pointers and `raw_fd` is open.
        #[allow(unsafe_code)]
        let mut rc = unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                fstype.as_ptr(),
                mount_flags,
                opts_with_allow_other.as_ptr().cast(),
            )
        };
        if rc != 0 {
            // Fallback without `allow_other` for unprivileged user namespaces.
            let opts_basic = CString::new(format!(
                "fd={raw_fd},rootmode=40000,user_id={uid},group_id={gid},max_read={FUSE_MAX_WRITE_BYTES}"
            ))
            .map_err(|err| VfsError::InvalidInput(err.to_string()))?;
            // SAFETY: Valid NUL-terminated strings and open `/dev/fuse` fd.
            #[allow(unsafe_code)]
            {
                rc = unsafe {
                    libc::mount(
                        source.as_ptr(),
                        target.as_ptr(),
                        fstype.as_ptr(),
                        mount_flags,
                        opts_basic.as_ptr().cast(),
                    )
                };
            }
        }
        if rc != 0 {
            return Err(VfsError::Io(io::Error::last_os_error()));
        }

        let kernel_supports_pt = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .is_ok_and(|release| parse_kernel_release_supports_fuse_passthrough(&release));
        let binder: Option<Arc<dyn PassthroughBinder>> = if kernel_supports_pt {
            Some(Arc::new(LinuxPassthroughBinder {
                dev_fuse_fd: raw_fd,
            }))
        } else {
            None
        };
        let session = Arc::new(FuseSession::new(engine, binder));
        let session_bg = Arc::clone(&session);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let thread_name = format!("mabox-vfs-fuse-{raw_fd}");

        let worker = thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                let mut reader = dev_fuse;
                let mut buf = vec![0_u8; (FUSE_MAX_WRITE_BYTES as usize) + 65_536];
                while !stop_bg.load(Ordering::Relaxed) {
                    let read_len = match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    };
                    if let Some(reply) = session_bg.handle_frame(&buf[..read_len]) {
                        let _ = reader.write_all(&reply);
                    }
                }
            })
            .map_err(VfsError::Io)?;

        Ok(HostFuseMount {
            mountpoint,
            session,
            stop,
            worker: Some(worker),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn kernel_release_and_cap_sys_admin_parsers_cover_boundaries() {
        assert!(parse_kernel_release_supports_fuse_passthrough("6.9.0"));
        assert!(parse_kernel_release_supports_fuse_passthrough(
            "6.12.15-generic"
        ));
        assert!(parse_kernel_release_supports_fuse_passthrough(
            "7.0.0-1022-gcp"
        ));
        assert!(!parse_kernel_release_supports_fuse_passthrough("6.8.12"));
        assert!(!parse_kernel_release_supports_fuse_passthrough("5.15.0"));
        assert!(!parse_kernel_release_supports_fuse_passthrough("invalid"));

        assert!(parse_proc_status_has_cap_sys_admin(
            "Name:\tmabox\nCapEff:\t000001ffffffffff\n"
        ));
        assert!(parse_proc_status_has_cap_sys_admin(
            "CapEff:\t0000000000200000\n"
        ));
        assert!(!parse_proc_status_has_cap_sys_admin(
            "CapEff:\t00000000001fffff\n"
        ));
        assert!(!parse_proc_status_has_cap_sys_admin("NoCapLine:\t1\n"));

        // Pure capability matrix covers all 4 host states deterministically.
        let no_dev = evaluate_host_fuse_capabilities(
            false,
            Some("7.0.0-gcp"),
            Some("CapEff:\t000001ffffffffff\n"),
        );
        assert!(!no_dev.dev_fuse_available);
        assert!(!no_dev.passthrough_capable);
        assert!(no_dev.detail.contains("not found"));

        let old_kernel = evaluate_host_fuse_capabilities(
            true,
            Some("6.8.0"),
            Some("CapEff:\t000001ffffffffff\n"),
        );
        assert!(old_kernel.dev_fuse_available);
        assert!(!old_kernel.passthrough_capable);
        assert!(old_kernel.detail.contains("without passthrough"));

        let no_cap = evaluate_host_fuse_capabilities(
            true,
            Some("7.0.0-gcp"),
            Some("CapEff:\t0000000000000000\n"),
        );
        assert!(no_cap.dev_fuse_available);
        assert!(!no_cap.passthrough_capable);
        assert!(no_cap.detail.contains("CAP_SYS_ADMIN absent"));

        let full = evaluate_host_fuse_capabilities(
            true,
            Some("7.0.0-gcp"),
            Some("CapEff:\t0000000000200000\n"),
        );
        assert!(full.dev_fuse_available);
        assert!(full.passthrough_capable);
        assert!(full.detail.contains("FUSE_PASSTHROUGH available"));

        let probed = probe_host_fuse_capabilities();
        assert_ne!(probed.detail, "");

        #[cfg(target_os = "linux")]
        {
            use crate::backend::InMemoryObjectStore;
            use crate::cache::{TenantReadCache, VfsCacheConfig};
            use crate::engine::VfsEngineOptions;
            use crate::fuse_abi::{FUSE_IN_HEADER_LEN, FuseSession, init_flags, opcode};
            use mabox_control::ObjectStoreMountConfig;

            let root = std::env::temp_dir()
                .join(format!("mabox-host-fuse-accessors-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "hf"));
            store.seed_object("a.txt", b"abc".to_vec());
            let cache =
                Arc::new(TenantReadCache::new(VfsCacheConfig::new(root.join("cache"))).unwrap());
            let engine = Arc::new(
                MaboxVfsEngine::new(
                    VfsEngineOptions::new(
                        "hf",
                        "t1",
                        "/mnt/hf",
                        root.join("stage"),
                        1,
                        ObjectStoreMountConfig {
                            endpoint: "https://oss.example.com".into(),
                            bucket: "hf".into(),
                            ..ObjectStoreMountConfig::default()
                        },
                    ),
                    store,
                    cache,
                )
                .unwrap(),
            );
            let session = Arc::new(FuseSession::new(engine, None));
            let mut req = Vec::new();
            let mut body = Vec::new();
            body.extend_from_slice(&7_u32.to_ne_bytes());
            body.extend_from_slice(&40_u32.to_ne_bytes());
            body.extend_from_slice(&65_536_u32.to_ne_bytes());
            body.extend_from_slice(
                &u32::try_from(init_flags::FUSE_ASYNC_READ)
                    .unwrap()
                    .to_ne_bytes(),
            );
            let init_len = u32::try_from(FUSE_IN_HEADER_LEN + body.len()).unwrap();
            req.extend_from_slice(&init_len.to_ne_bytes());
            req.extend_from_slice(&opcode::FUSE_INIT.to_ne_bytes());
            req.extend_from_slice(&1_u64.to_ne_bytes());
            req.extend_from_slice(&0_u64.to_ne_bytes());
            req.extend_from_slice(&[0_u8; 16]);
            req.extend_from_slice(&body);
            let _ = session.handle_frame(&req);

            // Trigger 1 cached open + 1 userspace read to verify HostFuseMount::stats().
            let mut lookup = Vec::new();
            let lookup_name = b"a.txt\0";
            let lookup_len = u32::try_from(FUSE_IN_HEADER_LEN + lookup_name.len()).unwrap();
            lookup.extend_from_slice(&lookup_len.to_ne_bytes());
            lookup.extend_from_slice(&opcode::FUSE_LOOKUP.to_ne_bytes());
            lookup.extend_from_slice(&2_u64.to_ne_bytes());
            lookup.extend_from_slice(&crate::engine::ROOT_INO.to_ne_bytes());
            lookup.extend_from_slice(&[0_u8; 16]);
            lookup.extend_from_slice(lookup_name);
            let lreply = session.handle_frame(&lookup).unwrap();
            let ino = u64::from_ne_bytes(lreply[16..24].try_into().unwrap());

            let mut open_frame = Vec::new();
            let open_len = u32::try_from(FUSE_IN_HEADER_LEN + 8).unwrap();
            open_frame.extend_from_slice(&open_len.to_ne_bytes());
            open_frame.extend_from_slice(&opcode::FUSE_OPEN.to_ne_bytes());
            open_frame.extend_from_slice(&3_u64.to_ne_bytes());
            open_frame.extend_from_slice(&ino.to_ne_bytes());
            open_frame.extend_from_slice(&[0_u8; 24]);
            let _ = session.handle_frame(&open_frame);

            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let mount = HostFuseMount {
                mountpoint: root.join("mnt"),
                session,
                stop: Arc::clone(&stop),
                worker: None,
            };
            assert_eq!(mount.negotiated_caps().major, 7);
            assert_eq!(mount.negotiated_caps().minor, 40);
            assert_eq!(mount.stats().cached_opens, 1);
            assert!(!stop.load(std::sync::atomic::Ordering::SeqCst));
            drop(mount);
            assert!(stop.load(std::sync::atomic::Ordering::SeqCst));
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires Linux 6.9+ kernel, /dev/fuse, and CAP_SYS_ADMIN"]
    #[allow(clippy::too_many_lines)]
    fn linux_kernel_fuse_passthrough_zero_userspace_reads_and_clean_backing_close() {
        use std::fs::{self, File};
        use std::io::Read as _;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        use mabox_control::{ObjectStoreMountConfig, OciImageMountConfig};

        use crate::backend::InMemoryObjectStore;
        use crate::cache::{TenantReadCache, VfsCacheConfig};
        use crate::engine::VfsEngineOptions;
        use crate::oci_backend::{OciVfsBackend, oci_mount_engine_config};

        let caps = probe_host_fuse_capabilities();
        assert!(
            caps.passthrough_capable,
            "host must support Linux 6.9+ FUSE_PASSTHROUGH with CAP_SYS_ADMIN: {caps:?}"
        );

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("mabox-fuse-pt-live-{}-{nonce}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        // 1) Single-chunk cached remote object: warm read 1 -> passthrough read 2 with ZERO
        //    userspace FUSE_READs + concurrent dual open sharing one backing_id.
        let payload = b"linux-6.9-fuse-passthrough-zero-userspace-read-verified!".repeat(64);
        let store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "pt"));
        store.seed_object("cached.bin", payload.clone());
        let cache =
            Arc::new(TenantReadCache::new(VfsCacheConfig::new(root.join("cache"))).unwrap());
        let engine = Arc::new(
            MaboxVfsEngine::new(
                VfsEngineOptions::new(
                    "pt",
                    "tenant-pt",
                    "/mnt/pt",
                    root.join("stage"),
                    1,
                    ObjectStoreMountConfig {
                        endpoint: "https://oss.example.com".into(),
                        bucket: "pt".into(),
                        ..ObjectStoreMountConfig::default()
                    },
                ),
                store,
                Arc::clone(&cache),
            )
            .unwrap(),
        );
        let mnt_dir = root.join("mnt-oss");
        let mount = HostFuseMount::mount(engine, &mnt_dir).expect("mount /dev/fuse");

        let file_path = mnt_dir.join("cached.bin");
        // Cold read #1 warms NVMe chunk cache via userspace FUSE_READ.
        let cold_bytes = fs::read(&file_path).expect("cold read");
        assert_eq!(cold_bytes, payload);
        assert!(
            mount.negotiated_caps().passthrough_enabled,
            "kernel must negotiate FUSE_PASSTHROUGH in FUSE_INIT: {:?}",
            mount.negotiated_caps()
        );
        // Wait briefly for asynchronous kernel FUSE_RELEASE from cold read #1.
        std::thread::sleep(Duration::from_millis(50));

        let before = mount.stats();
        assert!(before.userspace_reads >= 1);

        // Warm concurrent dual-open #2 & #3: both MUST attach FUSE_PASSTHROUGH with ZERO
        // userspace FUSE_READ calls and share the exact same kernel backing_id (0 -EIO!).
        let mut f1 = File::open(&file_path).expect("passthrough open 1");
        let mut f2 = File::open(&file_path).expect("passthrough open 2");
        let mut b1 = Vec::new();
        let mut b2 = Vec::new();
        f1.read_to_end(&mut b1).expect("passthrough read 1");
        f2.read_to_end(&mut b2).expect("passthrough read 2");
        assert_eq!(b1, payload);
        assert_eq!(b2, payload);
        drop(f1);
        drop(f2);
        std::thread::sleep(Duration::from_millis(50));

        let after = mount.stats();
        assert_eq!(
            after.userspace_reads, before.userspace_reads,
            "FUSE_PASSTHROUGH reads must invoke ZERO userspace FUSE_READs (before={before:?}, after={after:?})"
        );
        assert!(after.passthrough_opens >= before.passthrough_opens + 2);
        assert!(after.passthrough_backing_reuses > before.passthrough_backing_reuses);
        assert_eq!(after.backing_opens, after.backing_closes);
        drop(mount);

        // 2) Multi-chunk (>512 KiB) OciVfsBackend::UnpackedDir file: hits FUSE_PASSTHROUGH
        //    on the VERY FIRST open with ZERO userspace FUSE_READ invocations!
        let unpacked_dir = root.join("oci-unpacked");
        fs::create_dir_all(&unpacked_dir).unwrap();
        let big_payload = vec![0xA5_u8; 512 * 1024 + 4096];
        fs::write(unpacked_dir.join("weights.bin"), &big_payload).unwrap();
        let oci_cfg = OciImageMountConfig {
            image_ref: "ghcr.io/mabox/test:v1".to_owned(),
            ..OciImageMountConfig::default()
        };
        let oci_backend = Arc::new(
            OciVfsBackend::from_unpacked_dir(
                unpacked_dir,
                &format!("sha256:{}", "a".repeat(64)),
                &oci_cfg,
            )
            .unwrap(),
        );
        let oci_engine = Arc::new(
            MaboxVfsEngine::new(
                VfsEngineOptions::new(
                    "oci",
                    "tenant-pt",
                    "/mnt/oci",
                    root.join("stage-oci"),
                    1,
                    oci_mount_engine_config(&oci_cfg),
                ),
                oci_backend,
                cache,
            )
            .unwrap(),
        );
        let oci_mnt_dir = root.join("mnt-oci");
        let oci_mount =
            HostFuseMount::mount(oci_engine, &oci_mnt_dir).expect("mount OCI /dev/fuse");
        let read_big = fs::read(oci_mnt_dir.join("weights.bin")).expect("first-open OCI read");
        assert_eq!(read_big, big_payload);
        std::thread::sleep(Duration::from_millis(50));

        let oci_stats = oci_mount.stats();
        assert!(oci_mount.negotiated_caps().passthrough_enabled);
        assert_eq!(
            oci_stats.userspace_reads, 0,
            "unpacked OCI file must bypass userspace FUSE_READ on VERY FIRST open: {oci_stats:?}"
        );
        assert_eq!(oci_stats.passthrough_opens, 1);
        assert_eq!(oci_stats.backing_opens, 1);
        assert_eq!(oci_stats.backing_closes, 1);
        drop(oci_mount);

        let _ = fs::remove_dir_all(&root);
    }
}
