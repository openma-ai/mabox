//! Targeted Linux 5.10+ `pidfd_open(2)` + `process_madvise(2)` (`MADV_PAGEOUT`)
//! anonymous-page reclaim for idle sandbox / worker subprocesses (Issue #104).
//!
//! Complements cgroup v2 `memory.reclaim` (#94) by paging out only private
//! anonymous writable VMAs of a specific idle PID directly into `zram` swap
//! without disturbing shared page cache or sibling processes, and degrades
//! cleanly to [`ProcessMadviseReclaimOutcome::Unsupported`] on kernels older
//! than Linux 5.10 or non-Linux hosts.

/// Minimum VMA length (64 KiB) worth issuing a `process_madvise(MADV_PAGEOUT)`
/// call against (avoids syscall overhead on tiny guard/TLS pages).
pub const MIN_RECLAIM_VMA_BYTES: u64 = 65_536;

/// Page alignment for `process_madvise` byte budgets (4 KiB).
const PAGE_ALIGN_BYTES: u64 = 4096;

/// One private writable anonymous VMA range parsed from `/proc/<pid>/maps`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnonVmaRange {
    pub start: usize,
    pub len: usize,
}

/// Structured outcome of a targeted [`reclaim_process_anonymous_pages`] call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessMadviseReclaimOutcome {
    /// Kernel accepted `MADV_PAGEOUT` on `vmas_advised` anonymous VMAs totaling `bytes_advised`.
    Reclaimed {
        bytes_advised: u64,
        vmas_advised: usize,
    },
    /// No eligible private anonymous VMAs found or `max_bytes == 0`.
    NothingToReclaim,
    /// Target process exited before or during reclaim (`ESRCH`).
    ProcessExited,
    /// Insufficient privileges (`CAP_SYS_NICE` / same-UID ptrace scope; `EPERM`/`EACCES`).
    PermissionDenied,
    /// Host OS or kernel does not support `pidfd_open` + `process_madvise(MADV_PAGEOUT)`.
    Unsupported,
}

impl ProcessMadviseReclaimOutcome {
    /// Returns `true` when at least one byte was advised for `MADV_PAGEOUT`.
    #[must_use]
    pub const fn is_reclaimed(self) -> bool {
        matches!(self, Self::Reclaimed { bytes_advised, .. } if bytes_advised > 0)
    }
}

/// Pure parser extracting private writable anonymous VMA ranges (`rw-p`, inode `0`,
/// anonymous / `[heap]` / `[anon:...]`) from Linux `/proc/<pid>/maps` text up to
/// `max_bytes` (rounded down to 4 KiB page boundaries).
///
/// Explicitly excludes file-backed mappings, shared mappings (`rw-s`), `[stack]`,
/// `[vvar]`, `[vdso]`, `[vsyscall]`, and tiny VMAs `< 64 KiB`.
#[must_use]
pub fn parse_reclaimable_anon_vmas(maps_text: &str, max_bytes: u64) -> Vec<AnonVmaRange> {
    let budget = (max_bytes / PAGE_ALIGN_BYTES) * PAGE_ALIGN_BYTES;
    if budget < PAGE_ALIGN_BYTES {
        return Vec::new();
    }
    let mut remaining = budget;
    let mut ranges = Vec::new();
    for line in maps_text.lines() {
        if remaining < PAGE_ALIGN_BYTES {
            break;
        }
        let mut cols = line.split_whitespace();
        let Some(addr_range) = cols.next() else {
            continue;
        };
        let Some(perms) = cols.next() else {
            continue;
        };
        // Only private readable+writable non-executable anonymous mappings.
        if perms != "rw-p" {
            continue;
        }
        let Some(_offset) = cols.next() else {
            continue;
        };
        let Some(_dev) = cols.next() else {
            continue;
        };
        let Some(inode) = cols.next() else {
            continue;
        };
        if inode != "0" {
            continue;
        }
        let path = cols.next().unwrap_or("");
        let is_eligible_anon = path.is_empty() || path == "[heap]" || path.starts_with("[anon:");
        if !is_eligible_anon {
            continue;
        }
        let Some((start_hex, end_hex)) = addr_range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            u64::from_str_radix(start_hex, 16),
            u64::from_str_radix(end_hex, 16),
        ) else {
            continue;
        };
        let Some(vma_len) = end.checked_sub(start) else {
            continue;
        };
        if vma_len < MIN_RECLAIM_VMA_BYTES {
            continue;
        }
        let slice_len = (vma_len.min(remaining) / PAGE_ALIGN_BYTES) * PAGE_ALIGN_BYTES;
        if slice_len == 0 {
            continue;
        }
        let (Ok(start_usize), Ok(len_usize)) = (usize::try_from(start), usize::try_from(slice_len))
        else {
            continue;
        };
        ranges.push(AnonVmaRange {
            start: start_usize,
            len: len_usize,
        });
        remaining -= slice_len;
    }
    ranges
}

/// Triggers targeted Linux 5.10+ `pidfd_open(2)` + `process_madvise(MADV_PAGEOUT)`
/// against private anonymous VMAs of `pid`, capped at `max_bytes`.
///
/// On non-Linux hosts or older kernels (`ENOSYS`/`EINVAL`), returns
/// [`ProcessMadviseReclaimOutcome::Unsupported`] safely so callers can fall back
/// to cgroup v2 `memory.reclaim` or no-op.
#[must_use]
pub fn reclaim_process_anonymous_pages(pid: u32, max_bytes: u64) -> ProcessMadviseReclaimOutcome {
    if pid == 0 || max_bytes < PAGE_ALIGN_BYTES {
        return ProcessMadviseReclaimOutcome::NothingToReclaim;
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::reclaim_pid_anon_pages(pid, max_bytes)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (pid, max_bytes);
        ProcessMadviseReclaimOutcome::Unsupported
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod linux_impl {
    use std::fs;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::{ProcessMadviseReclaimOutcome, parse_reclaimable_anon_vmas};

    // Linux uapi/asm-generic/mman-common.h: `#define MADV_PAGEOUT 21` (Linux >= 5.4).
    const MADV_PAGEOUT: libc::c_int = 21;
    // Bounded batch size strictly below `IOV_MAX` (1024).
    const IOV_BATCH_MAX: usize = 64;

    pub(super) fn reclaim_pid_anon_pages(pid: u32, max_bytes: u64) -> ProcessMadviseReclaimOutcome {
        let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
            return ProcessMadviseReclaimOutcome::NothingToReclaim;
        };
        let maps_path = format!("/proc/{pid}/maps");
        let maps_text = match fs::read_to_string(&maps_path) {
            Ok(text) => text,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return ProcessMadviseReclaimOutcome::ProcessExited;
            }
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                return ProcessMadviseReclaimOutcome::PermissionDenied;
            }
            Err(_) => return ProcessMadviseReclaimOutcome::Unsupported,
        };
        let ranges = parse_reclaimable_anon_vmas(&maps_text, max_bytes);
        if ranges.is_empty() {
            return ProcessMadviseReclaimOutcome::NothingToReclaim;
        }

        // SAFETY: `SYS_pidfd_open` takes `(pid_t, unsigned int flags)` and returns
        // either a new file descriptor >= 0 or -1 with errno set.
        let pidfd_raw = unsafe { libc::syscall(libc::SYS_pidfd_open, raw_pid, 0_u32) };
        if pidfd_raw < 0 {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ESRCH) => ProcessMadviseReclaimOutcome::ProcessExited,
                Some(libc::EPERM | libc::EACCES) => ProcessMadviseReclaimOutcome::PermissionDenied,
                _ => ProcessMadviseReclaimOutcome::Unsupported,
            };
        }
        let Ok(pidfd_fd) = libc::c_int::try_from(pidfd_raw) else {
            return ProcessMadviseReclaimOutcome::Unsupported;
        };
        // SAFETY: `pidfd_fd >= 0` is a freshly opened pidfd owned exclusively here.
        let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd_fd) };

        let mut total_bytes: u64 = 0;
        let mut total_vmas: usize = 0;
        for chunk in ranges.chunks(IOV_BATCH_MAX) {
            let iovecs: Vec<libc::iovec> = chunk
                .iter()
                .map(|r| libc::iovec {
                    iov_base: r.start as *mut libc::c_void,
                    iov_len: r.len,
                })
                .collect();
            // SAFETY: `pidfd` is a valid open pidfd; `iovecs` points to a valid
            // slice of `iovecs.len()` `libc::iovec` structs describing addresses in
            // the target process's virtual address space (never dereferenced in ours).
            let ret = unsafe {
                libc::syscall(
                    libc::SYS_process_madvise,
                    pidfd.as_raw_fd(),
                    iovecs.as_ptr(),
                    iovecs.len(),
                    MADV_PAGEOUT,
                    0_u32,
                )
            };
            if ret < 0 {
                let err = io::Error::last_os_error();
                if total_bytes > 0 {
                    break;
                }
                return match err.raw_os_error() {
                    Some(libc::ESRCH) => ProcessMadviseReclaimOutcome::ProcessExited,
                    Some(libc::EPERM | libc::EACCES) => {
                        ProcessMadviseReclaimOutcome::PermissionDenied
                    }
                    _ => ProcessMadviseReclaimOutcome::Unsupported,
                };
            }
            total_bytes = total_bytes.saturating_add(u64::try_from(ret).unwrap_or(0));
            total_vmas = total_vmas.saturating_add(chunk.len());
        }

        if total_bytes > 0 {
            ProcessMadviseReclaimOutcome::Reclaimed {
                bytes_advised: total_bytes,
                vmas_advised: total_vmas,
            }
        } else {
            ProcessMadviseReclaimOutcome::NothingToReclaim
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_reclaimable_anon_vmas_filters_non_anon_and_respects_budget() {
        let sample = "\
00400000-00500000 r-xp 00000000 08:01 12345 /usr/bin/firecracker
00600000-00602000 rw-p 00000000 00:00 0 [heap]
00700000-00710000 rw-p 00000000 00:00 0 [heap]
7f0000000000-7f0000100000 rw-s 00000000 00:00 0 /memfd:guest
7f0001000000-7f0001100000 rw-p 00000000 08:01 999 /var/lib/mabox/snap.mem
7f0002000000-7f0002080000 rw-p 00000000 00:00 0
7f0003000000-7f0003040000 rw-p 00000000 00:00 0 [anon:guest-ram]
7ffd00000000-7ffd00100000 rw-p 00000000 00:00 0 [stack]
7ffd00200000-7ffd00300000 r--p 00000000 00:00 0 [vvar]
bad-range rw-p 00000000 00:00 0
00200000-00100000 rw-p 00000000 00:00 0
";
        // Budget < 4 KiB returns empty; exact 4 KiB returns 1 page from first eligible VMA.
        assert_eq!(parse_reclaimable_anon_vmas(sample, 4095), Vec::new());
        assert_eq!(
            parse_reclaimable_anon_vmas(sample, 4096),
            vec![AnonVmaRange {
                start: 0x0070_0000,
                len: 4096,
            }]
        );

        // Full budget selects exact-64 KiB [heap] (0x10000), bare anon (512 KiB), and [anon:guest-ram] (256 KiB).
        let all = parse_reclaimable_anon_vmas(sample, 1024 * 1024);
        assert_eq!(
            all,
            vec![
                AnonVmaRange {
                    start: 0x0070_0000,
                    len: 0x0001_0000,
                },
                AnonVmaRange {
                    start: 0x7f00_0200_0000,
                    len: 0x0008_0000,
                },
                AnonVmaRange {
                    start: 0x7f00_0300_0000,
                    len: 0x0004_0000,
                },
            ]
        );

        // Exact remaining == 4096 after first 64 KiB VMA takes 4 KiB from next VMA.
        let exact_rem = parse_reclaimable_anon_vmas(sample, 64 * 1024 + 4096 + 123);
        assert_eq!(
            exact_rem,
            vec![
                AnonVmaRange {
                    start: 0x0070_0000,
                    len: 0x0001_0000,
                },
                AnonVmaRange {
                    start: 0x7f00_0200_0000,
                    len: 4096,
                },
            ]
        );
    }

    #[test]
    fn outcome_helpers_and_boundary_guards() {
        assert!(
            ProcessMadviseReclaimOutcome::Reclaimed {
                bytes_advised: 4096,
                vmas_advised: 1,
            }
            .is_reclaimed()
        );
        assert!(
            !ProcessMadviseReclaimOutcome::Reclaimed {
                bytes_advised: 0,
                vmas_advised: 0,
            }
            .is_reclaimed()
        );
        assert!(!ProcessMadviseReclaimOutcome::NothingToReclaim.is_reclaimed());
        assert!(!ProcessMadviseReclaimOutcome::Unsupported.is_reclaimed());

        assert_eq!(
            reclaim_process_anonymous_pages(0, 64 * 1024),
            ProcessMadviseReclaimOutcome::NothingToReclaim
        );
        assert_eq!(
            reclaim_process_anonymous_pages(1234, 4095),
            ProcessMadviseReclaimOutcome::NothingToReclaim
        );
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            reclaim_process_anonymous_pages(1234, 64 * 1024),
            ProcessMadviseReclaimOutcome::Unsupported
        );
    }
}
