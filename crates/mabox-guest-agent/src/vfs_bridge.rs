//! Stateless guest-side `FUSE-over-vsock` bridge (`GUEST_VFS_VSOCK_PORT = 1028`,
//! ADR-015 Phase 2).
//!
//! Responsibilities inside the microVM guest:
//! - Opens `/dev/fuse` and mounts `fuse.mabox-vfs` (`MS_NOSUID | MS_NODEV`, plus
//!   `MS_RDONLY` when read-only) on `MountAttach`
//! - Forwards raw kernel FUSE requests over vsock (`VfsVsockFrame::FuseRequest`)
//!   with bounded in-flight concurrency (`VFS_VSOCK_MAX_IN_FLIGHT = 64`) and
//!   writes host replies (`VfsVsockFrame::FuseResponse`) back to `/dev/fuse`
//! - Keeps `/dev/fuse` file descriptors alive across Firecracker Pause/Snapshot,
//!   Resume, Fork, and Cross-Node Restore via `QuiesceReq`/`QuiesceAck` and
//!   `PostRestoreHandshake`/`PostRestoreAck`
//! - Runs a hard disconnect watchdog (`VFS_VSOCK_DISCONNECT_ABORT_SECS = 30s`):
//!   if the host disconnects unexpectedly without `QuiesceReq`, aborts active
//!   `/dev/fuse` mounts so no guest process remains wedged in D-state.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::guest_vfs::{
    GuestVfsBridgeEffect, GuestVfsBridgeError, GuestVfsBridgeEvent, GuestVfsBridgeFsm,
    GuestVfsBridgeState,
};
use mabox_protocol::{
    VFS_VSOCK_DISCONNECT_ABORT_SECS, VFS_VSOCK_MAX_IN_FLIGHT, VfsVsockFrame,
    read_vfs_vsock_frame_opt, write_vfs_vsock_frame,
};

const QUIESCE_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const FUSE_POSIX_EIO: i32 = 5;
/// Read buffer size for Linux `/dev/fuse` requests (`1 MiB + 64 KiB`).
///
/// Linux `fs/fuse/dev.c:fuse_dev_do_read` requires the read buffer to hold at
/// least `sizeof(fuse_in_header) + sizeof(fuse_write_in) + fc->max_write`
/// (`40 + 40 + 1_048_576 = 1_048_656` bytes after `FUSE_INIT` negotiates
/// `max_write = 1 MiB`); smaller buffers fail immediately with `-EINVAL`.
#[cfg(any(target_os = "linux", test))]
const GUEST_FUSE_DEV_READ_BUF_BYTES: usize = 1_114_112;
const FUSE_OPCODE_FORGET: u32 = 2;
const FUSE_OPCODE_BATCH_FORGET: u32 = 42;

/// Returns `true` for one-way Linux FUSE kernel requests (`FUSE_FORGET`,
/// `FUSE_BATCH_FORGET`) that NEVER receive a `FuseResponse` from the host.
///
/// Counting these toward `in_flight` leaks slots until `max_in_flight` (64)
/// is reached and permanently deadlocks `/dev/fuse` inside the microVM.
fn is_one_way_fuse_request(raw_fuse: &[u8]) -> bool {
    let Some(opcode_bytes) = raw_fuse.get(4..8).and_then(|s| <[u8; 4]>::try_from(s).ok()) else {
        return false;
    };
    matches!(
        u32::from_ne_bytes(opcode_bytes),
        FUSE_OPCODE_FORGET | FUSE_OPCODE_BATCH_FORGET
    )
}

/// Encodes a Linux FUSE `fuse_out_header` (`len=16, error=-EIO, unique`) from
/// a raw `fuse_in_header` so a failed vsock send wakes the waiting guest
/// kernel thread immediately instead of wedging it in D-state.
fn encode_fuse_eio_reply(raw_fuse: &[u8]) -> Option<[u8; 16]> {
    let unique_bytes: [u8; 8] = raw_fuse.get(8..16)?.try_into().ok()?;
    let unique = u64::from_ne_bytes(unique_bytes);
    if unique == 0 {
        return None;
    }
    Some(encode_fuse_error_for_unique(unique, FUSE_POSIX_EIO))
}

fn encode_fuse_error_for_unique(unique: u64, errno: i32) -> [u8; 16] {
    let mut out = [0_u8; 16];
    out[0..4].copy_from_slice(&16_u32.to_ne_bytes());
    out[4..8].copy_from_slice(&(-errno).to_ne_bytes());
    out[8..16].copy_from_slice(&unique.to_ne_bytes());
    out
}

/// Read-only guest interface to a Firecracker `virtio-pmem` Chunk Slab (`Route B`).
pub trait GuestPmemSlabReader: Send + Sync {
    /// Total accessible size of the mapped read-only slab device in bytes.
    fn size_bytes(&self) -> u64;

    /// Reads exact `buf.len()` bytes starting at `offset` directly from the
    /// read-only `virtio-pmem` device (`pread` over kernel DAX, zero `unsafe`).
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if `offset + buf.len()` is out of bounds or I/O fails.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
}

/// Factory opening a guest `virtio-pmem` device path read-only during `PmemSlabEnable`.
pub trait GuestPmemSlabOpener: Send + Sync {
    /// Opens `device_path` read-only and returns a [`GuestPmemSlabReader`].
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] when the device does not exist or cannot be opened.
    fn open_readonly(&self, device_path: &str) -> io::Result<Arc<dyn GuestPmemSlabReader>>;
}

/// Default OS file-backed read-only opener for `/dev/pmemX` (and regular test slab files).
#[derive(Debug, Default)]
pub struct OsFilePmemSlabOpener;

struct OsFilePmemSlabReader {
    #[cfg(unix)]
    file: std::fs::File,
    #[cfg(not(unix))]
    file: Mutex<std::fs::File>,
    size_bytes: u64,
    /// `true` when opened with Linux `O_DIRECT` (mandatory on raw `/dev/pmem*`
    /// block devices so recycled slab slots NEVER read stale guest `bdev` page
    /// cache bytes!). Requires 4 KiB-aligned offset, length, and destination buffer.
    #[cfg(target_os = "linux")]
    direct_io: bool,
}

impl GuestPmemSlabReader for OsFilePmemSlabReader {
    fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "pmem offset overflow"))?;
        if end > self.size_bytes {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "pmem read end {end} exceeds device size {}",
                    self.size_bytes
                ),
            ));
        }
        #[cfg(target_os = "linux")]
        if self.direct_io {
            use std::os::unix::fs::FileExt;
            const ALIGN: usize = 4096;
            if !offset.is_multiple_of(ALIGN as u64) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("O_DIRECT pmem offset {offset} must be 4 KiB aligned"),
                ));
            }
            if buf.is_empty() {
                return Ok(());
            }
            let aligned_len = buf
                .len()
                .checked_add(ALIGN - 1)
                .map_or(buf.len(), |v| v & !(ALIGN - 1));
            // 100% safe Rust 4 KiB-aligned bounce slice (`unsafe_code = "forbid"`).
            let mut raw = vec![0_u8; aligned_len + ALIGN];
            let misalign = raw.as_ptr().addr() & (ALIGN - 1);
            let start = (ALIGN - misalign) & (ALIGN - 1);
            let aligned_slice = &mut raw[start..start + aligned_len];
            self.file.read_exact_at(aligned_slice, offset)?;
            buf.copy_from_slice(&aligned_slice[..buf.len()]);
            return Ok(());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.read_exact_at(buf, offset)
        }
        #[cfg(not(unix))]
        {
            use std::io::{Seek, SeekFrom};
            let mut guard = self.file.lock().unwrap_or_else(PoisonError::into_inner);
            guard.seek(SeekFrom::Start(offset))?;
            guard.read_exact(buf)
        }
    }
}

impl GuestPmemSlabOpener for OsFilePmemSlabOpener {
    fn open_readonly(&self, device_path: &str) -> io::Result<Arc<dyn GuestPmemSlabReader>> {
        use std::io::{Seek, SeekFrom};
        #[cfg(target_os = "linux")]
        let (mut file, direct_io) = {
            use std::os::unix::fs::OpenOptionsExt;
            let is_pmem_dev = device_path.starts_with("/dev/pmem");
            match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(nix::fcntl::OFlag::O_DIRECT.bits())
                .open(device_path)
            {
                Ok(f) => (f, true),
                Err(err) if !is_pmem_dev && err.kind() == io::ErrorKind::InvalidInput => {
                    // Non-block test files on tmpfs may not support O_DIRECT; regular
                    // `/dev/pmem*` block devices MUST fail closed if O_DIRECT is rejected
                    // to prevent stale guest `bdev` page-cache reads on recycled slots.
                    (
                        std::fs::OpenOptions::new().read(true).open(device_path)?,
                        false,
                    )
                }
                Err(err) => return Err(err),
            }
        };
        #[cfg(not(target_os = "linux"))]
        let mut file = std::fs::OpenOptions::new().read(true).open(device_path)?;
        let meta_len = file.metadata().map_or(0, |m| m.len());
        // On Linux block devices (`/dev/pmem0`), `metadata().len()` is 0; seeking to EOF
        // queries the exact kernel block device size in bytes using 100% safe Rust.
        let size_bytes = if meta_len > 0 {
            meta_len
        } else {
            let end = file.seek(SeekFrom::End(0))?;
            let _ = file.seek(SeekFrom::Start(0));
            end
        };
        Ok(Arc::new(OsFilePmemSlabReader {
            #[cfg(unix)]
            file,
            #[cfg(not(unix))]
            file: Mutex::new(file),
            size_bytes,
            #[cfg(target_os = "linux")]
            direct_io,
        }))
    }
}

struct ActiveGuestPmemSlab {
    reader: Arc<dyn GuestPmemSlabReader>,
    slot_size_bytes: u32,
    slot_count: u32,
    slab_epoch: u64,
}

/// Abstraction over a single mounted guest `/dev/fuse` file descriptor.
pub trait GuestFuseDevice: Send + Sync {
    /// Reads the next raw Linux FUSE kernel request, or `Ok(None)` once closed.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] on unexpected device I/O failure.
    fn read_request(&self) -> io::Result<Option<Vec<u8>>>;

    /// Writes a raw Linux FUSE kernel reply back to `/dev/fuse`.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the write fails.
    fn write_response(&self, raw_fuse: &[u8]) -> io::Result<()>;

    /// Signals shutdown / aborts pending reads on this FUSE device.
    fn close(&self);
}

/// Platform mounter creating and tearing down guest `/dev/fuse` mounts.
pub trait GuestFuseMounter: Send + Sync {
    /// Opens `/dev/fuse` and mounts it onto `mount_path`.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if `/dev/fuse` or `mount(2)` fails.
    fn attach(
        &self,
        mount_id: u32,
        mount_path: &str,
        read_only: bool,
    ) -> io::Result<Arc<dyn GuestFuseDevice>>;

    /// Lazily detaches `mount_path` (`MNT_DETACH`).
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if unmount fails.
    fn detach(&self, mount_path: &str) -> io::Result<()>;
}

/// Linux `/dev/fuse` implementation backed by `nix::mount::mount` and `umount2`.
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
pub struct LinuxDevFuseMounter;

#[cfg(target_os = "linux")]
struct LinuxDevFuseDevice {
    reader: Mutex<std::fs::File>,
    writer: Mutex<std::fs::File>,
    closed: AtomicBool,
}

#[cfg(target_os = "linux")]
impl GuestFuseDevice for LinuxDevFuseDevice {
    // Live Linux kernel `/dev/fuse` reader; buffer size invariant is checked at
    // compile time and end-to-end on real Firecracker KVM microVMs.
    #[cfg_attr(mutants, mutants::skip)]
    fn read_request(&self) -> io::Result<Option<Vec<u8>>> {
        if self.closed.load(Ordering::Acquire) {
            return Ok(None);
        }
        // Linux FUSE requires read buffer >= header + fuse_write_in + negotiated max_write (1 MiB).
        let mut buf = vec![0_u8; GUEST_FUSE_DEV_READ_BUF_BYTES];
        let mut guard = self.reader.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            match guard.read(&mut buf) {
                Ok(0) => return Ok(None),
                Ok(n) => {
                    buf.truncate(n);
                    return Ok(Some(buf));
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    if self.closed.load(Ordering::Acquire) {
                        return Ok(None);
                    }
                }
                Err(err) => {
                    if self.closed.load(Ordering::Acquire)
                        || err.raw_os_error() == Some(19 /* ENODEV */)
                    {
                        return Ok(None);
                    }
                    return Err(err);
                }
            }
        }
    }

    fn write_response(&self, raw_fuse: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        guard.write_all(raw_fuse)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }
}

#[cfg(target_os = "linux")]
impl GuestFuseMounter for LinuxDevFuseMounter {
    fn attach(
        &self,
        _mount_id: u32,
        mount_path: &str,
        read_only: bool,
    ) -> io::Result<Arc<dyn GuestFuseDevice>> {
        use std::fs::OpenOptions;
        use std::os::fd::AsRawFd;

        std::fs::create_dir_all(mount_path)?;
        let dev_fuse = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/fuse")?;
        let writer = dev_fuse.try_clone()?;
        let fd = dev_fuse.as_raw_fd();

        let mut flags = nix::mount::MsFlags::MS_NOSUID | nix::mount::MsFlags::MS_NODEV;
        if read_only {
            flags |= nix::mount::MsFlags::MS_RDONLY;
        }
        let opts =
            format!("fd={fd},rootmode=40000,user_id=0,group_id=0,max_read=131072,allow_other");
        nix::mount::mount(
            Some("mabox-vfs"),
            mount_path,
            Some("fuse.mabox-vfs"),
            flags,
            Some(opts.as_str()),
        )
        .map_err(|err| io::Error::from_raw_os_error(err as i32))?;

        Ok(Arc::new(LinuxDevFuseDevice {
            reader: Mutex::new(dev_fuse),
            writer: Mutex::new(writer),
            closed: AtomicBool::new(false),
        }))
    }

    fn detach(&self, mount_path: &str) -> io::Result<()> {
        match nix::mount::umount2(mount_path, nix::mount::MntFlags::MNT_DETACH) {
            Ok(()) | Err(nix::errno::Errno::EINVAL | nix::errno::Errno::ENOENT) => Ok(()),
            Err(err) => Err(io::Error::from_raw_os_error(err as i32)),
        }
    }
}

struct ActiveGuestMount {
    mount_path: String,
    device: Arc<dyn GuestFuseDevice>,
    stop: Arc<AtomicBool>,
}

struct BridgeState {
    fsm: GuestVfsBridgeState,
    /// Shell-only wall-clock deadline paired with `fsm.pending_quiesce_initial_in_flight`.
    quiesce_deadline: Option<Instant>,
}

impl BridgeState {
    fn new(max_in_flight: u32) -> Self {
        Self {
            fsm: GuestVfsBridgeState::new(max_in_flight),
            quiesce_deadline: None,
        }
    }

    fn step(
        &mut self,
        event: GuestVfsBridgeEvent,
    ) -> Result<Vec<GuestVfsBridgeEffect>, GuestVfsBridgeError> {
        let outcome = GuestVfsBridgeFsm::step(&self.fsm, &event)?;
        mabox_core::invariant!(
            GuestVfsBridgeFsm::check_invariants(&outcome.state).is_ok(),
            "GuestVfsBridgeFsm violated invariant after {event:?}"
        );
        self.fsm = outcome.state;
        if self.fsm.pending_quiesce_initial_in_flight.is_none() {
            self.quiesce_deadline = None;
        }
        if outcome
            .effects
            .iter()
            .any(|e| matches!(e, GuestVfsBridgeEffect::ArmQuiesceDrainDeadline))
        {
            self.quiesce_deadline = Some(Instant::now() + QUIESCE_DRAIN_TIMEOUT);
        }
        Ok(outcome.effects)
    }

    fn drain_expired_quiesce_deadline(&mut self) -> Vec<GuestVfsBridgeEffect> {
        if self.quiesce_deadline.is_some_and(|d| Instant::now() >= d) {
            self.step(GuestVfsBridgeEvent::QuiesceDrainDeadlineExpired)
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    }
}

/// Stateless guest-side `FUSE-over-vsock` bridge surviving host reconnects and
/// Firecracker Pause/Snapshot/Resume/Fork/Restore cycles.
pub struct GuestVfsBridge {
    mounter: Arc<dyn GuestFuseMounter>,
    slab_opener: Arc<dyn GuestPmemSlabOpener>,
    pmem_slab: Arc<Mutex<Option<ActiveGuestPmemSlab>>>,
    mounts: Arc<Mutex<HashMap<u32, ActiveGuestMount>>>,
    writer: Arc<Mutex<Option<Box<dyn Write + Send>>>>,
    state: Arc<(Mutex<BridgeState>, Condvar)>,
    disconnect_abort_timeout: Duration,
    aborted_count: Arc<AtomicU32>,
}

impl GuestVfsBridge {
    /// Creates a new [`GuestVfsBridge`] with default ADR-015 production limits
    /// (`max_in_flight = 64`, `disconnect_abort_timeout = 30s`).
    #[must_use]
    pub fn new(mounter: Arc<dyn GuestFuseMounter>) -> Self {
        Self::with_timeouts(
            mounter,
            u32::try_from(VFS_VSOCK_MAX_IN_FLIGHT).unwrap_or(64),
            Duration::from_secs(VFS_VSOCK_DISCONNECT_ABORT_SECS),
        )
    }

    /// Creates a [`GuestVfsBridge`] with custom concurrency and watchdog bounds
    /// (used primarily by unit tests).
    #[must_use]
    pub fn with_timeouts(
        mounter: Arc<dyn GuestFuseMounter>,
        max_in_flight: u32,
        disconnect_abort_timeout: Duration,
    ) -> Self {
        Self::with_slab_opener(
            mounter,
            Arc::new(OsFilePmemSlabOpener),
            max_in_flight,
            disconnect_abort_timeout,
        )
    }

    /// Creates a [`GuestVfsBridge`] with a custom [`GuestPmemSlabOpener`] (Route B).
    #[must_use]
    pub fn with_slab_opener(
        mounter: Arc<dyn GuestFuseMounter>,
        slab_opener: Arc<dyn GuestPmemSlabOpener>,
        max_in_flight: u32,
        disconnect_abort_timeout: Duration,
    ) -> Self {
        Self {
            mounter,
            slab_opener,
            pmem_slab: Arc::new(Mutex::new(None)),
            mounts: Arc::new(Mutex::new(HashMap::new())),
            writer: Arc::new(Mutex::new(None)),
            state: Arc::new((
                Mutex::new(BridgeState::new(max_in_flight.max(1))),
                Condvar::new(),
            )),
            disconnect_abort_timeout,
            aborted_count: Arc::new(AtomicU32::new(0)),
        }
    }

    /// Returns the list of currently active guest `mount_id`s.
    #[must_use]
    pub fn active_mount_ids(&self) -> Vec<u32> {
        let (lock, _) = &*self.state;
        let st = lock.lock().unwrap_or_else(PoisonError::into_inner);
        st.fsm.active_mounts.iter().copied().collect()
    }

    /// Returns how many times the unplanned-disconnect watchdog aborted mounts.
    #[must_use]
    pub fn aborted_mount_count(&self) -> u32 {
        self.aborted_count.load(Ordering::Acquire)
    }

    /// Serves one host vsock stream until EOF or transport error.
    ///
    /// Multiple sequential connections reuse the same surviving `/dev/fuse`
    /// descriptors so guest open FDs never return `EIO`/`ESTALE` across Pause,
    /// Resume, Fork, or Cross-Node Restore.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] on frame decode/encode I/O errors.
    #[allow(clippy::too_many_lines)]
    pub fn serve_connection<R: Read, W: Write + Send + 'static>(
        &self,
        mut reader: R,
        writer: W,
    ) -> io::Result<()> {
        {
            let mut w_guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
            *w_guard = Some(Box::new(writer));
        }
        {
            let (lock, cvar) = &*self.state;
            let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = st.step(GuestVfsBridgeEvent::HostTransportConnected);
            cvar.notify_all();
        }

        let mut loop_result = Ok(());
        loop {
            match read_vfs_vsock_frame_opt(&mut reader) {
                Ok(Some(frame)) => {
                    if let Err(err) = self.handle_host_frame(frame) {
                        loop_result = Err(err);
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    loop_result = Err(err);
                    break;
                }
            }
        }

        // Clear active writer and execute any disconnect effects emitted by the FSM.
        {
            let mut w_guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
            *w_guard = None;
        }
        let effects = {
            let (lock, cvar) = &*self.state;
            let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
            let effects = st
                .step(GuestVfsBridgeEvent::HostDisconnect)
                .unwrap_or_default();
            cvar.notify_all();
            effects
        };
        for effect in effects {
            if let GuestVfsBridgeEffect::ArmDisconnectWatchdog { disconnect_epoch } = effect {
                self.spawn_disconnect_watchdog(disconnect_epoch);
            }
        }

        loop_result
    }

    fn send_frame(&self, frame: &VfsVsockFrame) -> io::Result<()> {
        let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(writer) = guard.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "VFS vsock stream is not connected",
            ));
        };
        write_vfs_vsock_frame(writer, frame)
    }

    fn emit_quiesce_effects(&self, effects: &[GuestVfsBridgeEffect]) -> io::Result<()> {
        for effect in effects {
            if let GuestVfsBridgeEffect::EmitQuiesceAck { drained_in_flight } = *effect {
                let active_mounts = self.active_mount_ids();
                self.send_frame(&VfsVsockFrame::QuiesceAck {
                    drained_in_flight,
                    active_mounts,
                })?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn handle_host_frame(&self, frame: VfsVsockFrame) -> io::Result<()> {
        match frame {
            VfsVsockFrame::MountAttach {
                mount_id,
                mount_path,
                read_only,
            } => {
                let res = self.attach_mount(mount_id, &mount_path, read_only);
                let ack = match res {
                    Ok(()) => VfsVsockFrame::MountAttachAck {
                        mount_id,
                        ok: true,
                        error: None,
                    },
                    Err(err) => VfsVsockFrame::MountAttachAck {
                        mount_id,
                        ok: false,
                        error: Some(err.to_string()),
                    },
                };
                self.send_frame(&ack)
            }
            VfsVsockFrame::MountDetach { mount_id } => {
                let res = self.detach_mount(mount_id);
                let ack = match res {
                    Ok(()) => VfsVsockFrame::MountDetachAck {
                        mount_id,
                        ok: true,
                        error: None,
                    },
                    Err(err) => VfsVsockFrame::MountDetachAck {
                        mount_id,
                        ok: false,
                        error: Some(err.to_string()),
                    },
                };
                self.send_frame(&ack)
            }
            VfsVsockFrame::FuseResponse { mount_id, raw_fuse } => {
                let device = {
                    let guard = self.mounts.lock().unwrap_or_else(PoisonError::into_inner);
                    guard.get(&mount_id).map(|m| Arc::clone(&m.device))
                };
                if let Some(dev) = device {
                    let _ = dev.write_response(&raw_fuse);
                }
                let effects = {
                    let (lock, cvar) = &*self.state;
                    let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
                    let mut effects = st
                        .step(GuestVfsBridgeEvent::CompleteFuseRequest)
                        .unwrap_or_default();
                    effects.extend(st.drain_expired_quiesce_deadline());
                    cvar.notify_all();
                    effects
                };
                self.emit_quiesce_effects(&effects)
            }
            VfsVsockFrame::QuiesceReq { fence_token } => {
                let effects = {
                    let (lock, cvar) = &*self.state;
                    let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
                    let effects = match st.step(GuestVfsBridgeEvent::QuiesceReq { fence_token }) {
                        Ok(effects) => effects,
                        Err(GuestVfsBridgeError::StaleFence) => {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!(
                                    "stale QuiesceReq fence_token {fence_token} < current {}",
                                    st.fsm.fence.fence_token
                                ),
                            ));
                        }
                        Err(err) => {
                            return Err(io::Error::other(format!("QuiesceReq rejected: {err:?}")));
                        }
                    };
                    cvar.notify_all();
                    effects
                };
                // Non-blocking: sends QuiesceAck immediately if FSM emitted it,
                // otherwise keeps the serve_connection reader loop running so
                // pending FuseResponse frames drain and trigger EmitQuiesceAck.
                self.emit_quiesce_effects(&effects)
            }
            VfsVsockFrame::PostRestoreHandshake {
                generation,
                fence_token,
                expected_mounts,
            } => {
                let active = self.active_mount_ids();
                let mut restored_mounts = Vec::new();
                let mut missing_mounts = Vec::new();
                for id in expected_mounts {
                    if active.binary_search(&id).is_ok() {
                        restored_mounts.push(id);
                    } else {
                        missing_mounts.push(id);
                    }
                }
                {
                    let (lock, cvar) = &*self.state;
                    let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
                    match st.step(GuestVfsBridgeEvent::ResumeAfterRestore {
                        generation,
                        fence_token,
                    }) {
                        Ok(_) => {}
                        Err(GuestVfsBridgeError::StaleFence) => {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!(
                                    "stale PostRestoreHandshake ({generation}, {fence_token}) < current ({}, {})",
                                    st.fsm.fence.generation, st.fsm.fence.fence_token
                                ),
                            ));
                        }
                        Err(err) => {
                            return Err(io::Error::other(format!(
                                "PostRestoreHandshake rejected: {err:?}"
                            )));
                        }
                    }
                    cvar.notify_all();
                }
                // Invalidate any pre-restore pmem slab mapping until host sends a
                // fresh `PmemSlabEnable` with the post-restore `slab_epoch`.
                *self
                    .pmem_slab
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                self.send_frame(&VfsVsockFrame::PostRestoreAck {
                    restored_mounts,
                    missing_mounts,
                })
            }
            VfsVsockFrame::PmemSlabEnable {
                slab_device,
                slot_size_bytes,
                slot_count,
                slab_epoch,
            } => {
                let required_bytes =
                    u64::from(slot_count).saturating_mul(u64::from(slot_size_bytes));
                let ack = if slot_size_bytes == 0 || slot_count == 0 || slab_epoch == 0 {
                    VfsVsockFrame::PmemSlabEnableAck {
                        ok: false,
                        mapped_bytes: 0,
                        error: Some("invalid pmem slab geometry or epoch".to_owned()),
                    }
                } else {
                    match self.slab_opener.open_readonly(&slab_device) {
                        Ok(reader) if reader.size_bytes() >= required_bytes => {
                            let mapped_bytes = reader.size_bytes();
                            *self
                                .pmem_slab
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner) =
                                Some(ActiveGuestPmemSlab {
                                    reader,
                                    slot_size_bytes,
                                    slot_count,
                                    slab_epoch,
                                });
                            VfsVsockFrame::PmemSlabEnableAck {
                                ok: true,
                                mapped_bytes,
                                error: None,
                            }
                        }
                        Ok(reader) => VfsVsockFrame::PmemSlabEnableAck {
                            ok: false,
                            mapped_bytes: reader.size_bytes(),
                            error: Some(format!(
                                "pmem device {slab_device} size {} < required {required_bytes}",
                                reader.size_bytes()
                            )),
                        },
                        Err(err) => VfsVsockFrame::PmemSlabEnableAck {
                            ok: false,
                            mapped_bytes: 0,
                            error: Some(format!("open {slab_device} failed: {err}")),
                        },
                    }
                };
                self.send_frame(&ack)
            }
            VfsVsockFrame::FuseReadSlabResponse {
                mount_id,
                fuse_unique,
                slot_id,
                slot_gen,
                slab_epoch,
                data_len,
            } => {
                let device = {
                    let guard = self.mounts.lock().unwrap_or_else(PoisonError::into_inner);
                    guard.get(&mount_id).map(|m| Arc::clone(&m.device))
                };
                let slab_read_result: Result<Vec<u8>, ()> = {
                    let guard = self
                        .pmem_slab
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if let Some(slab) = guard.as_ref()
                        && slab.slab_epoch == slab_epoch
                        && slot_id < slab.slot_count
                        && data_len <= slab.slot_size_bytes
                    {
                        let total_len = 16_usize + data_len as usize;
                        let mut reply = vec![0_u8; total_len];
                        let total_u32 = u32::try_from(total_len).unwrap_or(16);
                        reply[0..4].copy_from_slice(&total_u32.to_ne_bytes());
                        reply[4..8].copy_from_slice(&0_i32.to_ne_bytes());
                        reply[8..16].copy_from_slice(&fuse_unique.to_ne_bytes());
                        let offset =
                            u64::from(slot_id).saturating_mul(u64::from(slab.slot_size_bytes));
                        if slab.reader.read_exact_at(offset, &mut reply[16..]).is_ok() {
                            Ok(reply)
                        } else {
                            Err(())
                        }
                    } else {
                        Err(())
                    }
                };
                if let Some(dev) = device {
                    if let Ok(reply) = slab_read_result {
                        let _ = dev.write_response(&reply);
                    } else {
                        let eio = encode_fuse_error_for_unique(fuse_unique, FUSE_POSIX_EIO);
                        let _ = dev.write_response(&eio);
                    }
                }
                // Release the leased slab slot immediately so host can recycle it safely.
                let _ = self.send_frame(&VfsVsockFrame::PmemSlabRelease {
                    slot_id,
                    slot_gen,
                    slab_epoch,
                });
                let effects = {
                    let (lock, cvar) = &*self.state;
                    let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
                    let mut effects = st
                        .step(GuestVfsBridgeEvent::CompleteFuseRequest)
                        .unwrap_or_default();
                    effects.extend(st.drain_expired_quiesce_deadline());
                    cvar.notify_all();
                    effects
                };
                self.emit_quiesce_effects(&effects)
            }
            // Ignore unexpected guest->host frame types received from peer.
            VfsVsockFrame::FuseRequest { .. }
            | VfsVsockFrame::MountAttachAck { .. }
            | VfsVsockFrame::MountDetachAck { .. }
            | VfsVsockFrame::QuiesceAck { .. }
            | VfsVsockFrame::PostRestoreAck { .. }
            | VfsVsockFrame::PmemSlabEnableAck { .. }
            | VfsVsockFrame::PmemSlabRelease { .. } => Ok(()),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn attach_mount(&self, mount_id: u32, mount_path: &str, read_only: bool) -> io::Result<()> {
        {
            let guard = self.mounts.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.contains_key(&mount_id) {
                return Ok(());
            }
        }
        let device = self.mounter.attach(mount_id, mount_path, read_only)?;
        let stop = Arc::new(AtomicBool::new(false));
        {
            let mut guard = self.mounts.lock().unwrap_or_else(PoisonError::into_inner);
            guard.insert(
                mount_id,
                ActiveGuestMount {
                    mount_path: mount_path.to_owned(),
                    device: Arc::clone(&device),
                    stop: Arc::clone(&stop),
                },
            );
        }
        {
            let (lock, cvar) = &*self.state;
            let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = st.step(GuestVfsBridgeEvent::MountAttach { mount_id });
            cvar.notify_all();
        }

        // Spawn reader pump forwarding `/dev/fuse` requests to the active host vsock writer.
        let writer = Arc::clone(&self.writer);
        let state = Arc::clone(&self.state);
        thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                let raw_fuse = match device.read_request() {
                    Ok(Some(req)) => req,
                    Ok(None) => break,
                    Err(err) => {
                        eprintln!(
                            "mabox-guest-agent: /dev/fuse read_request failed on mount {mount_id}: {err}"
                        );
                        break;
                    }
                };
                let one_way = is_one_way_fuse_request(&raw_fuse);
                let eio_reply = if one_way {
                    None
                } else {
                    encode_fuse_eio_reply(&raw_fuse)
                };
                // Wait until FSM permits forwarding (connected, mounted, !quiesced, < max_in_flight).
                let proceed = {
                    let (lock, cvar) = &*state;
                    let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
                    while !stop.load(Ordering::Acquire) && !st.fsm.can_begin_fuse_request() {
                        let (next, _) = cvar
                            .wait_timeout(st, Duration::from_millis(25))
                            .unwrap_or_else(PoisonError::into_inner);
                        st = next;
                    }
                    if stop.load(Ordering::Acquire) {
                        false
                    } else if one_way {
                        true
                    } else {
                        st.step(GuestVfsBridgeEvent::BeginFuseRequest).is_ok()
                    }
                };
                if !proceed {
                    if let Some(eio) = eio_reply {
                        let _ = device.write_response(&eio);
                    }
                    break;
                }
                let frame = VfsVsockFrame::FuseRequest { mount_id, raw_fuse };
                let send_ok = {
                    let mut w_guard = writer.lock().unwrap_or_else(PoisonError::into_inner);
                    w_guard
                        .as_mut()
                        .is_some_and(|w| write_vfs_vsock_frame(w, &frame).is_ok())
                };
                if one_way {
                    continue;
                }
                if !send_ok {
                    if let Some(eio) = eio_reply {
                        let _ = device.write_response(&eio);
                    }
                    let (effects, active_mounts) = {
                        let (lock, cvar) = &*state;
                        let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
                        let mut effects = st
                            .step(GuestVfsBridgeEvent::CompleteFuseRequest)
                            .unwrap_or_default();
                        effects.extend(st.drain_expired_quiesce_deadline());
                        let active_mounts: Vec<u32> =
                            st.fsm.active_mounts.iter().copied().collect();
                        cvar.notify_all();
                        (effects, active_mounts)
                    };
                    for effect in effects {
                        if let GuestVfsBridgeEffect::EmitQuiesceAck { drained_in_flight } = effect {
                            let ack = VfsVsockFrame::QuiesceAck {
                                drained_in_flight,
                                active_mounts: active_mounts.clone(),
                            };
                            let mut w_guard = writer.lock().unwrap_or_else(PoisonError::into_inner);
                            if let Some(w) = w_guard.as_mut() {
                                let _ = write_vfs_vsock_frame(w, &ack);
                            }
                        }
                    }
                }
            }
        });

        Ok(())
    }

    fn detach_mount(&self, mount_id: u32) -> io::Result<()> {
        let removed = {
            let mut guard = self.mounts.lock().unwrap_or_else(PoisonError::into_inner);
            guard.remove(&mount_id)
        };
        if let Some(active) = removed {
            active.stop.store(true, Ordering::Release);
            active.device.close();
            let effects = {
                let (lock, cvar) = &*self.state;
                let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
                let effects = st
                    .step(GuestVfsBridgeEvent::MountDetach { mount_id })
                    .unwrap_or_default();
                cvar.notify_all();
                effects
            };
            let _ = self.emit_quiesce_effects(&effects);
            self.mounter.detach(&active.mount_path)?;
        }
        Ok(())
    }

    fn spawn_disconnect_watchdog(&self, expected_epoch: u64) {
        let state = Arc::clone(&self.state);
        let mounts = Arc::clone(&self.mounts);
        let mounter = Arc::clone(&self.mounter);
        let aborted_count = Arc::clone(&self.aborted_count);
        let timeout = self.disconnect_abort_timeout;

        thread::spawn(move || {
            let deadline = Instant::now() + timeout;
            let (lock, cvar) = &*state;
            let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
            while st.fsm.should_wait_watchdog(expected_epoch) {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (next, _) = cvar
                    .wait_timeout(st, deadline.saturating_duration_since(now))
                    .unwrap_or_else(PoisonError::into_inner);
                st = next;
            }
            let effects = st
                .step(GuestVfsBridgeEvent::WatchdogExpired { expected_epoch })
                .unwrap_or_default();
            cvar.notify_all();
            drop(st);

            if effects
                .iter()
                .any(|e| matches!(e, GuestVfsBridgeEffect::AbortAllMountedFuseConns))
            {
                let drained: Vec<ActiveGuestMount> = {
                    let mut guard = mounts.lock().unwrap_or_else(PoisonError::into_inner);
                    guard.drain().map(|(_, m)| m).collect()
                };
                for active in drained {
                    active.stop.store(true, Ordering::Release);
                    active.device.close();
                    let _ = mounter.detach(&active.mount_path);
                    aborted_count.fetch_add(1, Ordering::AcqRel);
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::Cursor;

    use super::*;

    struct MockFuseDevice {
        inbound: Mutex<VecDeque<Vec<u8>>>,
        inbound_cvar: Condvar,
        outbound: Mutex<Vec<Vec<u8>>>,
        closed: AtomicBool,
    }

    impl MockFuseDevice {
        fn new() -> Self {
            Self {
                inbound: Mutex::new(VecDeque::new()),
                inbound_cvar: Condvar::new(),
                outbound: Mutex::new(Vec::new()),
                closed: AtomicBool::new(false),
            }
        }

        fn push_kernel_request(&self, raw: Vec<u8>) {
            let mut guard = self.inbound.lock().unwrap();
            guard.push_back(raw);
            self.inbound_cvar.notify_all();
        }
    }

    impl GuestFuseDevice for MockFuseDevice {
        fn read_request(&self) -> io::Result<Option<Vec<u8>>> {
            let mut guard = self.inbound.lock().unwrap();
            loop {
                if let Some(req) = guard.pop_front() {
                    return Ok(Some(req));
                }
                if self.closed.load(Ordering::Acquire) {
                    return Ok(None);
                }
                guard = self.inbound_cvar.wait(guard).unwrap();
            }
        }

        fn write_response(&self, raw_fuse: &[u8]) -> io::Result<()> {
            self.outbound.lock().unwrap().push(raw_fuse.to_vec());
            Ok(())
        }

        fn close(&self) {
            self.closed.store(true, Ordering::Release);
            self.inbound_cvar.notify_all();
        }
    }

    struct MockFuseMounter {
        devices: Mutex<HashMap<u32, Arc<MockFuseDevice>>>,
        detached: Mutex<Vec<String>>,
    }

    impl MockFuseMounter {
        fn new() -> Self {
            Self {
                devices: Mutex::new(HashMap::new()),
                detached: Mutex::new(Vec::new()),
            }
        }
    }

    impl GuestFuseMounter for MockFuseMounter {
        fn attach(
            &self,
            mount_id: u32,
            _mount_path: &str,
            _read_only: bool,
        ) -> io::Result<Arc<dyn GuestFuseDevice>> {
            let dev = Arc::new(MockFuseDevice::new());
            self.devices
                .lock()
                .unwrap()
                .insert(mount_id, Arc::clone(&dev));
            Ok(dev)
        }

        fn detach(&self, mount_path: &str) -> io::Result<()> {
            self.detached.lock().unwrap().push(mount_path.to_owned());
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn decode_all_frames(bytes: &[u8]) -> Vec<VfsVsockFrame> {
        let mut cursor = Cursor::new(bytes);
        let mut out = Vec::new();
        while let Some(frame) = read_vfs_vsock_frame_opt(&mut cursor).unwrap() {
            out.push(frame);
        }
        out
    }

    #[test]
    fn guest_vfs_bridge_survives_quiesce_disconnect_and_post_restore_handshake() {
        let mounter = Arc::new(MockFuseMounter::new());
        let bridge = GuestVfsBridge::with_timeouts(mounter.clone(), 64, Duration::from_secs(5));

        // Session 1: Attach mount 1, deliver a response, then Quiesce for snapshot!
        let mut session1_in = Vec::new();
        write_vfs_vsock_frame(
            &mut session1_in,
            &VfsVsockFrame::MountAttach {
                mount_id: 1,
                mount_path: "/mnt/data".to_owned(),
                read_only: true,
            },
        )
        .unwrap();
        write_vfs_vsock_frame(
            &mut session1_in,
            &VfsVsockFrame::FuseResponse {
                mount_id: 1,
                raw_fuse: b"reply-1".to_vec(),
            },
        )
        .unwrap();
        write_vfs_vsock_frame(
            &mut session1_in,
            &VfsVsockFrame::QuiesceReq { fence_token: 10 },
        )
        .unwrap();

        let session1_out = SharedBuf::default();
        bridge
            .serve_connection(Cursor::new(session1_in), session1_out.clone())
            .unwrap();
        let frames1 = decode_all_frames(&session1_out.0.lock().unwrap());
        assert_eq!(
            frames1,
            vec![
                VfsVsockFrame::MountAttachAck {
                    mount_id: 1,
                    ok: true,
                    error: None,
                },
                VfsVsockFrame::QuiesceAck {
                    drained_in_flight: 0,
                    active_mounts: vec![1],
                },
            ]
        );
        // Mount 1 survived the clean quiesced disconnect!
        assert_eq!(bridge.active_mount_ids(), vec![1]);

        // Session 2 (after Resume/Fork/Restore): PostRestoreHandshake reports surviving mount 1
        // and missing mount 2, then Detach tears down mount 1 cleanly.
        let mut session2_in = Vec::new();
        write_vfs_vsock_frame(
            &mut session2_in,
            &VfsVsockFrame::PostRestoreHandshake {
                generation: 2,
                fence_token: 11,
                expected_mounts: vec![1, 2],
            },
        )
        .unwrap();
        write_vfs_vsock_frame(
            &mut session2_in,
            &VfsVsockFrame::MountDetach { mount_id: 1 },
        )
        .unwrap();

        let session2_out = SharedBuf::default();
        bridge
            .serve_connection(Cursor::new(session2_in), session2_out.clone())
            .unwrap();
        let frames2 = decode_all_frames(&session2_out.0.lock().unwrap());
        assert_eq!(
            frames2,
            vec![
                VfsVsockFrame::PostRestoreAck {
                    restored_mounts: vec![1],
                    missing_mounts: vec![2],
                },
                VfsVsockFrame::MountDetachAck {
                    mount_id: 1,
                    ok: true,
                    error: None,
                },
            ]
        );
        assert_eq!(bridge.active_mount_ids(), Vec::<u32>::new());
        assert_eq!(
            mounter.devices.lock().unwrap()[&1]
                .outbound
                .lock()
                .unwrap()
                .as_slice(),
            &[b"reply-1".to_vec()]
        );
    }

    #[test]
    fn unplanned_disconnect_watchdog_aborts_unquiesced_mounts_to_prevent_d_state() {
        let mounter = Arc::new(MockFuseMounter::new());
        let bridge = GuestVfsBridge::with_timeouts(mounter.clone(), 64, Duration::from_millis(40));

        let mut wire_in = Vec::new();
        write_vfs_vsock_frame(
            &mut wire_in,
            &VfsVsockFrame::MountAttach {
                mount_id: 7,
                mount_path: "/mnt/crash".to_owned(),
                read_only: false,
            },
        )
        .unwrap();
        // Disconnect immediately WITHOUT sending `QuiesceReq`!
        let wire_out = SharedBuf::default();
        bridge
            .serve_connection(Cursor::new(wire_in), wire_out)
            .unwrap();

        // Push a kernel request and wait for watchdog to abort `/mnt/crash`.
        mounter.devices.lock().unwrap()[&7].push_kernel_request(b"req".to_vec());
        let deadline = Instant::now() + Duration::from_secs(2);
        while bridge.aborted_mount_count() == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(bridge.aborted_mount_count(), 1);
        assert_eq!(bridge.active_mount_ids(), Vec::<u32>::new());
        assert_eq!(
            mounter.detached.lock().unwrap().as_slice(),
            &["/mnt/crash".to_owned()]
        );
    }

    struct ChannelReader {
        rx: std::sync::mpsc::Receiver<Vec<u8>>,
        buf: Vec<u8>,
        pos: usize,
    }

    impl ChannelReader {
        fn new(rx: std::sync::mpsc::Receiver<Vec<u8>>) -> Self {
            Self {
                rx,
                buf: Vec::new(),
                pos: 0,
            }
        }
    }

    impl Read for ChannelReader {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            while self.pos >= self.buf.len() {
                match self.rx.recv() {
                    Ok(chunk) => {
                        self.buf = chunk;
                        self.pos = 0;
                    }
                    Err(_) => return Ok(0),
                }
            }
            let avail = &self.buf[self.pos..];
            let n = avail.len().min(out.len());
            out[..n].copy_from_slice(&avail[..n]);
            self.pos += n;
            Ok(n)
        }
    }

    struct FailAfterFirstFlush {
        flushes: usize,
    }

    impl Write for FailAfterFirstFlush {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.flushes >= 1 {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "vsock dropped"));
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    fn make_raw_fuse_in(unique: u64) -> Vec<u8> {
        let mut buf = vec![0_u8; 40];
        buf[0..4].copy_from_slice(&40_u32.to_ne_bytes());
        buf[4..8].copy_from_slice(&1_u32.to_ne_bytes()); // FUSE_LOOKUP
        buf[8..16].copy_from_slice(&unique.to_ne_bytes());
        buf
    }

    #[test]
    fn quiesce_with_in_flight_request_drains_without_deadlocking_reader_loop() {
        let mounter = Arc::new(MockFuseMounter::new());
        let bridge = Arc::new(GuestVfsBridge::with_timeouts(
            mounter.clone(),
            64,
            Duration::from_secs(5),
        ));

        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let send_frame = |frame: &VfsVsockFrame| {
            let mut bytes = Vec::new();
            write_vfs_vsock_frame(&mut bytes, frame).unwrap();
            tx.send(bytes).unwrap();
        };

        let out_buf = SharedBuf::default();
        let bridge_thread = Arc::clone(&bridge);
        let out_clone = out_buf.clone();
        let srv = thread::spawn(move || {
            bridge_thread.serve_connection(ChannelReader::new(rx), out_clone)
        });

        // 1. Attach mount 1.
        send_frame(&VfsVsockFrame::MountAttach {
            mount_id: 1,
            mount_path: "/mnt/live".to_owned(),
            read_only: false,
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        while !mounter.devices.lock().unwrap().contains_key(&1) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }

        // 2. Push one kernel FUSE request so in_flight becomes 1 and FuseRequest is written.
        mounter.devices.lock().unwrap()[&1].push_kernel_request(make_raw_fuse_in(99));
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let frames = decode_all_frames(&out_buf.0.lock().unwrap());
            if frames
                .iter()
                .any(|f| matches!(f, VfsVsockFrame::FuseRequest { mount_id: 1, .. }))
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for FuseRequest"
            );
            thread::sleep(Duration::from_millis(5));
        }

        // 3. Send QuiesceReq while in_flight == 1, then FuseResponse immediately after.
        let started = Instant::now();
        send_frame(&VfsVsockFrame::QuiesceReq { fence_token: 5 });
        send_frame(&VfsVsockFrame::FuseResponse {
            mount_id: 1,
            raw_fuse: b"ok-reply".to_vec(),
        });
        drop(tx);
        srv.join().unwrap().unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "QuiesceReq must NOT self-deadlock for 5s while waiting on FuseResponse"
        );

        let frames = decode_all_frames(&out_buf.0.lock().unwrap());
        assert!(frames.contains(&VfsVsockFrame::QuiesceAck {
            drained_in_flight: 1,
            active_mounts: vec![1],
        }));
        assert_eq!(
            mounter.devices.lock().unwrap()[&1]
                .outbound
                .lock()
                .unwrap()
                .as_slice(),
            &[b"ok-reply".to_vec()]
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn vsock_send_failure_writes_fuse_eio_reply_and_rejects_stale_fences() {
        let mounter = Arc::new(MockFuseMounter::new());
        let bridge = Arc::new(GuestVfsBridge::with_timeouts(
            mounter.clone(),
            64,
            Duration::from_secs(5),
        ));

        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let bridge_clone = Arc::clone(&bridge);
        let srv = thread::spawn(move || {
            bridge_clone
                .serve_connection(ChannelReader::new(rx), FailAfterFirstFlush { flushes: 0 })
        });

        let mut attach_bytes = Vec::new();
        write_vfs_vsock_frame(
            &mut attach_bytes,
            &VfsVsockFrame::MountAttach {
                mount_id: 2,
                mount_path: "/mnt/eio".to_owned(),
                read_only: false,
            },
        )
        .unwrap();
        tx.send(attach_bytes).unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while !mounter.devices.lock().unwrap().contains_key(&2) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }

        // Push FUSE request with unique=0x42; writer fails -> must synthesize -EIO reply!
        mounter.devices.lock().unwrap()[&2].push_kernel_request(make_raw_fuse_in(0x42));
        let deadline = Instant::now() + Duration::from_secs(2);
        let eio_reply = loop {
            if let Some(reply) = mounter.devices.lock().unwrap()[&2]
                .outbound
                .lock()
                .unwrap()
                .first()
                .cloned()
            {
                break reply;
            }
            assert!(Instant::now() < deadline, "expected synthesized -EIO reply");
            thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(eio_reply.len(), 16);
        assert_eq!(u32::from_ne_bytes(eio_reply[0..4].try_into().unwrap()), 16);
        assert_eq!(i32::from_ne_bytes(eio_reply[4..8].try_into().unwrap()), -5);
        assert_eq!(
            u64::from_ne_bytes(eio_reply[8..16].try_into().unwrap()),
            0x42
        );

        drop(tx);
        let _ = srv.join().unwrap();

        // Advance fence to (gen=3, fence=20), then verify regressive QuiesceReq and
        // PostRestoreHandshake are both rejected with PermissionDenied.
        let mut advance = Vec::new();
        write_vfs_vsock_frame(
            &mut advance,
            &VfsVsockFrame::PostRestoreHandshake {
                generation: 3,
                fence_token: 20,
                expected_mounts: vec![],
            },
        )
        .unwrap();
        bridge
            .serve_connection(Cursor::new(advance), SharedBuf::default())
            .unwrap();

        let mut stale_quiesce = Vec::new();
        write_vfs_vsock_frame(
            &mut stale_quiesce,
            &VfsVsockFrame::QuiesceReq { fence_token: 19 },
        )
        .unwrap();
        let err = bridge
            .serve_connection(Cursor::new(stale_quiesce), SharedBuf::default())
            .expect_err("stale QuiesceReq must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        let mut stale_restore = Vec::new();
        write_vfs_vsock_frame(
            &mut stale_restore,
            &VfsVsockFrame::PostRestoreHandshake {
                generation: 2,
                fence_token: 25,
                expected_mounts: vec![],
            },
        )
        .unwrap();
        let err = bridge
            .serve_connection(Cursor::new(stale_restore), SharedBuf::default())
            .expect_err("stale PostRestoreHandshake generation must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pmem_slab_zero_copy_read_release_and_post_restore_epoch_invalidation() {
        use std::fs::OpenOptions;
        use std::io::{Seek, SeekFrom};

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let slab_path = std::env::temp_dir().join(format!(
            "mabox-guest-pmem-slab-{}-{stamp}.pmem",
            std::process::id()
        ));
        let slot_size: u32 = 262_144;
        let slot_count: u32 = 8; // 2 MiB aligned
        let total_size = u64::from(slot_size) * u64::from(slot_count);
        let payload: Vec<u8> = (0..8192_usize)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        {
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&slab_path)
                .expect("create temp slab file");
            file.set_len(total_size).expect("set slab len");
            file.seek(SeekFrom::Start(u64::from(3_u32) * u64::from(slot_size)))
                .expect("seek slot 3");
            file.write_all(&payload).expect("write slot 3 payload");
            file.flush().expect("flush slab");
        }

        let mounter = Arc::new(MockFuseMounter::new());
        let bridge = GuestVfsBridge::with_timeouts(mounter.clone(), 64, Duration::from_secs(5));

        // Session 1: Attach mount 1, enable pmem slab epoch 1, serve zero-copy read from slot 3,
        // reject mismatched epoch 99 with -EIO, then Quiesce.
        let mut s1_in = Vec::new();
        write_vfs_vsock_frame(
            &mut s1_in,
            &VfsVsockFrame::MountAttach {
                mount_id: 1,
                mount_path: "/mnt/lake".to_owned(),
                read_only: true,
            },
        )
        .unwrap();
        write_vfs_vsock_frame(
            &mut s1_in,
            &VfsVsockFrame::PmemSlabEnable {
                slab_device: slab_path.display().to_string(),
                slot_size_bytes: slot_size,
                slot_count,
                slab_epoch: 1,
            },
        )
        .unwrap();
        write_vfs_vsock_frame(
            &mut s1_in,
            &VfsVsockFrame::FuseReadSlabResponse {
                mount_id: 1,
                fuse_unique: 0x1234,
                slot_id: 3,
                slot_gen: 1,
                slab_epoch: 1,
                data_len: 8192,
            },
        )
        .unwrap();
        // Stale/wrong epoch must synthesize -EIO rather than reading unverified data.
        write_vfs_vsock_frame(
            &mut s1_in,
            &VfsVsockFrame::FuseReadSlabResponse {
                mount_id: 1,
                fuse_unique: 0x5678,
                slot_id: 3,
                slot_gen: 2,
                slab_epoch: 99,
                data_len: 8192,
            },
        )
        .unwrap();
        write_vfs_vsock_frame(&mut s1_in, &VfsVsockFrame::QuiesceReq { fence_token: 1 }).unwrap();

        let s1_out = SharedBuf::default();
        bridge
            .serve_connection(Cursor::new(s1_in), s1_out.clone())
            .unwrap();
        let frames1 = decode_all_frames(&s1_out.0.lock().unwrap());
        assert_eq!(
            frames1,
            vec![
                VfsVsockFrame::MountAttachAck {
                    mount_id: 1,
                    ok: true,
                    error: None,
                },
                VfsVsockFrame::PmemSlabEnableAck {
                    ok: true,
                    mapped_bytes: total_size,
                    error: None,
                },
                VfsVsockFrame::PmemSlabRelease {
                    slot_id: 3,
                    slot_gen: 1,
                    slab_epoch: 1,
                },
                VfsVsockFrame::PmemSlabRelease {
                    slot_id: 3,
                    slot_gen: 2,
                    slab_epoch: 99,
                },
                VfsVsockFrame::QuiesceAck {
                    drained_in_flight: 0,
                    active_mounts: vec![1],
                },
            ]
        );

        let dev_out = mounter.devices.lock().unwrap()[&1]
            .outbound
            .lock()
            .unwrap()
            .clone();
        assert_eq!(dev_out.len(), 2);
        // Reply 0: 16-byte FUSE header + exact 8192-byte zero-copy slab payload!
        assert_eq!(dev_out[0].len(), 16 + 8192);
        assert_eq!(
            u32::from_ne_bytes(dev_out[0][0..4].try_into().unwrap()),
            16 + 8192
        );
        assert_eq!(i32::from_ne_bytes(dev_out[0][4..8].try_into().unwrap()), 0);
        assert_eq!(
            u64::from_ne_bytes(dev_out[0][8..16].try_into().unwrap()),
            0x1234
        );
        assert_eq!(&dev_out[0][16..], payload.as_slice());
        // Reply 1: mismatched epoch -> -EIO (-5).
        assert_eq!(dev_out[1].len(), 16);
        assert_eq!(i32::from_ne_bytes(dev_out[1][4..8].try_into().unwrap()), -5);
        assert_eq!(
            u64::from_ne_bytes(dev_out[1][8..16].try_into().unwrap()),
            0x5678
        );

        // Session 2 (PostRestoreHandshake): old epoch 1 slab MUST be invalidated until re-enabled!
        let mut s2_in = Vec::new();
        write_vfs_vsock_frame(
            &mut s2_in,
            &VfsVsockFrame::PostRestoreHandshake {
                generation: 2,
                fence_token: 2,
                expected_mounts: vec![1],
            },
        )
        .unwrap();
        write_vfs_vsock_frame(
            &mut s2_in,
            &VfsVsockFrame::FuseReadSlabResponse {
                mount_id: 1,
                fuse_unique: 0x9999,
                slot_id: 3,
                slot_gen: 1,
                slab_epoch: 1,
                data_len: 8192,
            },
        )
        .unwrap();
        let s2_out = SharedBuf::default();
        bridge
            .serve_connection(Cursor::new(s2_in), s2_out.clone())
            .unwrap();
        let dev_out2 = mounter.devices.lock().unwrap()[&1]
            .outbound
            .lock()
            .unwrap()
            .clone();
        assert_eq!(dev_out2.len(), 3);
        assert_eq!(dev_out2[2].len(), 16);
        assert_eq!(
            i32::from_ne_bytes(dev_out2[2][4..8].try_into().unwrap()),
            -5
        );
        assert_eq!(
            u64::from_ne_bytes(dev_out2[2][8..16].try_into().unwrap()),
            0x9999
        );

        let _ = std::fs::remove_file(&slab_path);
    }

    fn make_raw_fuse_header(opcode: u32, unique: u64) -> Vec<u8> {
        let mut raw = vec![0_u8; 40];
        raw[0..4].copy_from_slice(&40_u32.to_ne_bytes());
        raw[4..8].copy_from_slice(&opcode.to_ne_bytes());
        raw[8..16].copy_from_slice(&unique.to_ne_bytes());
        raw
    }

    #[test]
    fn guest_fuse_dev_read_buf_holds_negotiated_1mib_write_and_fits_vsock_frame() {
        const FUSE_IN_HEADER_LEN: usize = 40;
        const FUSE_WRITE_IN_LEN: usize = 40;
        const NEGOTIATED_MAX_WRITE: usize = 1024 * 1024;
        const {
            assert!(
                GUEST_FUSE_DEV_READ_BUF_BYTES
                    >= FUSE_IN_HEADER_LEN + FUSE_WRITE_IN_LEN + NEGOTIATED_MAX_WRITE
            );
            assert!(
                GUEST_FUSE_DEV_READ_BUF_BYTES <= mabox_protocol::MAX_VFS_VSOCK_FRAME_BYTES as usize
            );
        }
    }

    #[test]
    fn is_one_way_fuse_request_matches_only_forget_and_batch_forget() {
        assert!(!is_one_way_fuse_request(&[]));
        assert!(!is_one_way_fuse_request(&[0_u8; 7]));
        for opcode in [0_u32, 1, 3, 15, 26, 41, 43, u32::MAX] {
            let raw = make_raw_fuse_header(opcode, 1);
            assert!(
                !is_one_way_fuse_request(&raw),
                "opcode {opcode} is NOT one-way"
            );
        }
        assert!(is_one_way_fuse_request(&make_raw_fuse_header(
            FUSE_OPCODE_FORGET,
            1
        )));
        assert!(is_one_way_fuse_request(&make_raw_fuse_header(
            FUSE_OPCODE_BATCH_FORGET,
            2
        )));
    }

    #[test]
    fn one_way_fuse_forgets_do_not_leak_in_flight_or_deadlock() {
        let mounter = Arc::new(MockFuseMounter::new());
        // Deliberately small max_in_flight = 4 so leaking either FORGET or BATCH_FORGET
        // deadlocks long before all 24 one-way requests + 1 GETATTR are forwarded.
        let bridge = Arc::new(GuestVfsBridge::with_timeouts(
            mounter.clone(),
            4,
            Duration::from_secs(5),
        ));

        let (mut host_to_guest_w, host_to_guest_r) = os_pipe_pair();
        let out = SharedBuf::default();
        let bridge_srv = Arc::clone(&bridge);
        let out_srv = out.clone();
        let srv = thread::spawn(move || bridge_srv.serve_connection(host_to_guest_r, out_srv));

        write_vfs_vsock_frame(
            &mut host_to_guest_w,
            &VfsVsockFrame::MountAttach {
                mount_id: 1,
                mount_path: "/workspace".to_owned(),
                read_only: false,
            },
        )
        .unwrap();

        let attach_deadline = Instant::now() + Duration::from_millis(500);
        let dev = loop {
            if let Some(d) = mounter.devices.lock().unwrap().get(&1).cloned() {
                break d;
            }
            assert!(
                Instant::now() < attach_deadline,
                "timed out waiting for mount 1 attach"
            );
            thread::sleep(Duration::from_millis(5));
        };

        // Push 12 FUSE_FORGET + 12 FUSE_BATCH_FORGET (each > max_in_flight=4),
        // followed by 1 normal FUSE_GETATTR (opcode 3).
        for i in 1..=12_u64 {
            dev.push_kernel_request(make_raw_fuse_header(FUSE_OPCODE_FORGET, i));
        }
        for i in 13..=24_u64 {
            dev.push_kernel_request(make_raw_fuse_header(FUSE_OPCODE_BATCH_FORGET, i));
        }
        dev.push_kernel_request(make_raw_fuse_header(3, 777));

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let bytes = out.0.lock().unwrap().clone();
            let mut cursor = Cursor::new(bytes.as_slice());
            let mut fuse_reqs = 0_usize;
            while let Ok(Some(frame)) = read_vfs_vsock_frame_opt(&mut cursor) {
                if matches!(frame, VfsVsockFrame::FuseRequest { .. }) {
                    fuse_reqs += 1;
                }
            }
            if fuse_reqs == 25 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for 25 forwarded requests (got {fuse_reqs}); in_flight leaked!"
            );
            thread::sleep(Duration::from_millis(5));
        }

        // Only the single FUSE_GETATTR should occupy an in_flight slot!
        assert_eq!(bridge.state.0.lock().unwrap().fsm.in_flight, 1);

        // Deliver response for FUSE_GETATTR -> in_flight returns to 0 cleanly.
        write_vfs_vsock_frame(
            &mut host_to_guest_w,
            &VfsVsockFrame::FuseResponse {
                mount_id: 1,
                raw_fuse: encode_fuse_error_for_unique(777, 0).to_vec(),
            },
        )
        .unwrap();
        write_vfs_vsock_frame(
            &mut host_to_guest_w,
            &VfsVsockFrame::QuiesceReq { fence_token: 1 },
        )
        .unwrap();
        dev.close();
        drop(host_to_guest_w);
        srv.join().unwrap().unwrap();

        assert_eq!(bridge.state.0.lock().unwrap().fsm.in_flight, 0);
        let frames = decode_all_frames(&out.0.lock().unwrap());
        assert!(frames.contains(&VfsVsockFrame::QuiesceAck {
            drained_in_flight: 0,
            active_mounts: vec![1],
        }));
    }

    #[test]
    fn one_way_fuse_forget_send_failure_preserves_in_flight_and_skips_eio() {
        struct FailAfterNCallsWriter {
            allow_writes: Arc<AtomicU32>,
            written: Arc<Mutex<Vec<u8>>>,
        }
        impl Write for FailAfterNCallsWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let prev = self.allow_writes.load(Ordering::Acquire);
                if prev == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "injected failure",
                    ));
                }
                self.allow_writes.fetch_sub(1, Ordering::AcqRel);
                self.written.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mounter = Arc::new(MockFuseMounter::new());
        let bridge = Arc::new(GuestVfsBridge::with_timeouts(
            mounter.clone(),
            4,
            Duration::from_secs(5),
        ));
        let allow_writes = Arc::new(AtomicU32::new(100));
        let written = Arc::new(Mutex::new(Vec::new()));
        let writer = FailAfterNCallsWriter {
            allow_writes: Arc::clone(&allow_writes),
            written: Arc::clone(&written),
        };

        let (mut host_to_guest_w, host_to_guest_r) = os_pipe_pair();
        let bridge_srv = Arc::clone(&bridge);
        let srv = thread::spawn(move || bridge_srv.serve_connection(host_to_guest_r, writer));

        write_vfs_vsock_frame(
            &mut host_to_guest_w,
            &VfsVsockFrame::MountAttach {
                mount_id: 1,
                mount_path: "/workspace".to_owned(),
                read_only: false,
            },
        )
        .unwrap();

        let attach_deadline = Instant::now() + Duration::from_millis(500);
        let dev = loop {
            if let Some(d) = mounter.devices.lock().unwrap().get(&1).cloned() {
                break d;
            }
            assert!(
                Instant::now() < attach_deadline,
                "timed out waiting for mount 1 attach"
            );
            thread::sleep(Duration::from_millis(5));
        };

        // Send 1 normal FUSE_GETATTR so in_flight becomes 1.
        dev.push_kernel_request(make_raw_fuse_header(3, 101));
        let deadline = Instant::now() + Duration::from_secs(3);
        while bridge.state.0.lock().unwrap().fsm.in_flight != 1 {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }

        // Now fail all subsequent vsock writes, and push a one-way FUSE_FORGET.
        allow_writes.store(0, Ordering::Release);
        dev.push_kernel_request(make_raw_fuse_header(FUSE_OPCODE_FORGET, 102));
        // Wait until the mock inbound queue has drained the FUSE_FORGET.
        let drain_deadline = Instant::now() + Duration::from_secs(3);
        while !dev.inbound.lock().unwrap().is_empty() {
            assert!(Instant::now() < drain_deadline);
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(25));

        // Failed one-way send MUST NOT decrement in_flight (stays 1) and MUST NOT write -EIO!
        assert_eq!(bridge.state.0.lock().unwrap().fsm.in_flight, 1);
        assert!(dev.outbound.lock().unwrap().is_empty());

        dev.close();
        drop(host_to_guest_w);
        srv.join().unwrap().unwrap();
    }

    fn os_pipe_pair() -> (std::io::PipeWriter, std::io::PipeReader) {
        let (r, w) = std::io::pipe().unwrap();
        (w, r)
    }
}
