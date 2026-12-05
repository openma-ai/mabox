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

/// Probe result describing host Linux `/dev/fuse` and `FUSE_PASSTHROUGH` readiness.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HostFuseCapabilities {
    pub dev_fuse_available: bool,
    pub passthrough_capable: bool,
    pub detail: String,
}

/// Probes host `/dev/fuse` availability (and Linux >= 6.9 `FUSE_PASSTHROUGH` support).
#[must_use]
pub fn probe_host_fuse_capabilities() -> HostFuseCapabilities {
    #[cfg(target_os = "linux")]
    {
        let dev_fuse_available = Path::new("/dev/fuse").exists();
        let passthrough_capable = dev_fuse_available && linux_kernel_supports_fuse_passthrough();
        let detail = if !dev_fuse_available {
            "/dev/fuse not found on host".to_owned()
        } else if passthrough_capable {
            "/dev/fuse ready (Linux 6.9+ FUSE_PASSTHROUGH available)".to_owned()
        } else {
            "/dev/fuse ready (standard FUSE ABI 7.38+ without passthrough)".to_owned()
        };
        HostFuseCapabilities {
            dev_fuse_available,
            passthrough_capable,
            detail,
        }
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

#[cfg(target_os = "linux")]
fn linux_kernel_supports_fuse_passthrough() -> bool {
    let Ok(release) = std::fs::read_to_string("/proc/sys/kernel/osrelease") else {
        return false;
    };
    let mut nums = release
        .trim()
        .split(['.', '-', '+'])
        .filter_map(|part| part.parse::<u32>().ok());
    let (Some(major), Some(minor)) = (nums.next(), nums.next()) else {
        return false;
    };
    (major, minor) >= (6, 9)
}

/// Active host `/dev/fuse` mount handle serving one [`MaboxVfsEngine`].
///
/// Dropping the handle cleanly unmounts the host mountpoint (`MNT_DETACH`) and
/// terminates the FUSE dispatcher thread.
pub struct HostFuseMount {
    mountpoint: PathBuf,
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
}

#[cfg(target_os = "linux")]
impl Drop for HostFuseMount {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        linux_impl::detach_unmount(&self.mountpoint);
        if let Some(handle) = self.worker.take() {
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

    use super::{HostFuseMount, linux_kernel_supports_fuse_passthrough};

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

        let binder: Option<Arc<dyn PassthroughBinder>> = if linux_kernel_supports_fuse_passthrough()
        {
            Some(Arc::new(LinuxPassthroughBinder {
                dev_fuse_fd: raw_fd,
            }))
        } else {
            None
        };
        let session = Arc::new(FuseSession::new(engine, binder));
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
                    if let Some(reply) = session.handle_frame(&buf[..read_len]) {
                        let _ = reader.write_all(&reply);
                    }
                }
            })
            .map_err(VfsError::Io)?;

        Ok(HostFuseMount {
            mountpoint,
            stop,
            worker: Some(worker),
        })
    }
}
