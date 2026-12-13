//! Tier-1 Dual-Zone Host RAM Manager (`Pinned DMA/RDMA Slab` + `Unpinned Elastic Pool`)
//! and zero-copy [`MemoryRegion`] descriptor (Issue #231).
//!
//! Keeps the external 4-tier architecture (`Tier-0 HBM -> Tier-1 Host RAM -> Tier-2 NVMe ->
//! Tier-3 OSS/EC`) intact while partitioning Tier-1 internally into:
//! - **Pinned DMA/RDMA Slab** (hard-capped, default 20% of Tier-1 budget): page-aligned memory
//!   backed by Linux `mmap` + best-effort `mlock` (plus optional [`DeviceMemoryRegistrar`] hook
//!   for `cudaHostRegister` / RDMA `ibv_reg_mr` `lkey`) so GPU `PCIe` DMA and `GpuCheckpointFsm`
//!   VRAM snapshots transfer without pageable-memory bounce copies.
//! - **Unpinned Elastic Pool** (remaining 75–90% of Tier-1 budget): reclaimable pool for
//!   [`crate::SharedPageCache`] pages, warm KV blocks, and sandboxes.
//!
//! All pinned reservations enforce the hard-cap invariant `INV-S32` via
//! [`mabox_core::fsm::checkpoint::volatile_cache::evaluate_pinned_slab_alloc`].

#![deny(unsafe_op_in_unsafe_fn)]

use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use mabox_core::fsm::checkpoint::volatile_cache::evaluate_pinned_slab_alloc;

/// Default Tier-1 Pinned DMA/RDMA slab fraction (20% of total Tier-1 budget).
pub const DEFAULT_PINNED_SLAB_PERCENT: u8 = 20;
/// Maximum allowed Tier-1 Pinned DMA/RDMA slab fraction (50% hard safety ceiling).
pub const MAX_PINNED_SLAB_PERCENT: u8 = 50;
/// Default page alignment for pinned slab allocations (4 KiB).
pub const PINNED_SLAB_ALIGNMENT: usize = 4096;

/// Physical memory residency kind for a zero-copy [`MemoryRegion`] descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum MemoryDeviceKind {
    /// Standard pageable host RAM (reclaimable by OS/cgroup).
    HostUnpinned,
    /// Page-locked host RAM (`mlock` / `cudaHostRegister`) suitable for direct DMA/RDMA.
    HostPinned,
    /// Device GPU HBM / VRAM pointer (for `GPUDirect` / CUDA IPC staging).
    GpuVram,
}

/// Zero-copy memory region descriptor shared across Tier-1 slabs, `GpuCheckpointFsm`,
/// and `BulkMemory` Peer transports (`ptr + len + device_kind + optional rdma_lkey`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct MemoryRegion {
    /// Raw virtual address of the region start (represented as `usize` for `Send + Sync`).
    pub ptr_addr: usize,
    /// Length of the region in bytes.
    pub len: usize,
    /// Memory residency kind (`HostUnpinned | HostPinned | GpuVram`).
    pub device_kind: MemoryDeviceKind,
    /// Optional RDMA Memory Region local key (`lkey`) when registered on an IB/RoCE HCA.
    pub rdma_lkey: Option<u32>,
}

impl MemoryRegion {
    /// Constructs a [`MemoryRegion`] descriptor from an immutable host byte slice.
    #[must_use]
    pub fn from_host_slice(slice: &[u8], device_kind: MemoryDeviceKind) -> Self {
        Self {
            ptr_addr: slice.as_ptr() as usize,
            len: slice.len(),
            device_kind,
            rdma_lkey: None,
        }
    }

    /// Attaches an RDMA `lkey` to this descriptor.
    #[must_use]
    pub const fn with_rdma_lkey(mut self, lkey: u32) -> Self {
        self.rdma_lkey = Some(lkey);
        self
    }

    /// Returns `true` when this region is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Optional hardware registration hook for `cudaHostRegister` / RDMA `ibv_reg_mr` on
/// newly allocated pinned slabs (cleanly decoupled so cross-platform builds need no CUDA/verbs).
pub trait DeviceMemoryRegistrar: Send + Sync {
    /// Registers a host pinned buffer for DMA/RDMA and returns an optional RDMA `lkey`.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error if device registration fails.
    fn register_pinned(&self, ptr_addr: usize, len: usize) -> Result<Option<u32>, String>;

    /// Unregisters a previously registered host pinned buffer before OS release.
    fn unregister_pinned(&self, ptr_addr: usize, len: usize);
}

/// Configuration for [`Tier1RamManager`].
#[derive(Clone)]
pub struct Tier1RamConfig {
    /// Total Tier-1 Host RAM budget in bytes (Pinned + Unpinned combined).
    pub total_budget_bytes: u64,
    /// Hard cap on Pinned DMA/RDMA slab bytes (strictly `<= total_budget_bytes`).
    pub pinned_cap_bytes: u64,
    /// Whether to invoke OS `mlock(2)` on Linux pinned slabs (gracefully degrades if `RLIMIT_MEMLOCK` denies).
    pub try_mlock: bool,
    /// Optional CUDA / RDMA device memory registrar.
    pub registrar: Option<Arc<dyn DeviceMemoryRegistrar>>,
}

impl fmt::Debug for Tier1RamConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tier1RamConfig")
            .field("total_budget_bytes", &self.total_budget_bytes)
            .field("pinned_cap_bytes", &self.pinned_cap_bytes)
            .field("try_mlock", &self.try_mlock)
            .field("has_registrar", &self.registrar.is_some())
            .finish_non_exhaustive()
    }
}

impl Tier1RamConfig {
    /// Builds a config partitioning `total_budget_bytes` using `pinned_percent` (clamped to `0..=50%`).
    #[must_use]
    pub fn from_total_and_percent(total_budget_bytes: u64, pinned_percent: u8) -> Self {
        let clamped_pct = u64::from(pinned_percent.min(MAX_PINNED_SLAB_PERCENT));
        let pinned_cap_bytes = total_budget_bytes.saturating_mul(clamped_pct) / 100;
        Self {
            total_budget_bytes,
            pinned_cap_bytes,
            try_mlock: true,
            registrar: None,
        }
    }

    /// Returns the unpinned elastic pool budget (`total_budget_bytes - pinned_cap_bytes`).
    #[must_use]
    pub const fn unpinned_budget_bytes(&self) -> u64 {
        self.total_budget_bytes
            .saturating_sub(self.pinned_cap_bytes)
    }
}

/// Error returned by [`Tier1RamManager`] allocations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Tier1RamError {
    /// Requested allocation size was zero.
    ZeroSize,
    /// Pinned DMA/RDMA slab hard cap would be exceeded (fail-closed, `INV-S32`).
    PinnedCapExceeded { requested: u64, used: u64, cap: u64 },
    /// Unpinned elastic pool budget would be exceeded.
    UnpinnedBudgetExceeded { requested: u64, used: u64, cap: u64 },
    /// OS allocation (`mmap`) or device registration failed.
    AllocationFailed(String),
}

impl fmt::Display for Tier1RamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroSize => f.write_str("tier-1 RAM allocation size must be > 0"),
            Self::PinnedCapExceeded {
                requested,
                used,
                cap,
            } => write!(
                f,
                "tier-1 pinned DMA slab cap exceeded: requested={requested}, used={used}, cap={cap}"
            ),
            Self::UnpinnedBudgetExceeded {
                requested,
                used,
                cap,
            } => write!(
                f,
                "tier-1 unpinned elastic pool budget exceeded: requested={requested}, used={used}, cap={cap}"
            ),
            Self::AllocationFailed(msg) => write!(f, "tier-1 RAM allocation failed: {msg}"),
        }
    }
}

impl std::error::Error for Tier1RamError {}

/// Point-in-time accounting snapshot of [`Tier1RamManager`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Tier1RamStatsSnapshot {
    pub total_budget_bytes: u64,
    pub pinned_cap_bytes: u64,
    pub pinned_used_bytes: u64,
    pub unpinned_budget_bytes: u64,
    pub unpinned_used_bytes: u64,
    pub pinned_allocations_total: u64,
    pub pinned_rejections_cap: u64,
    pub mlock_succeeded_total: u64,
    pub mlock_fallback_total: u64,
}

#[derive(Debug, Default)]
struct Tier1RamBudgetState {
    pinned_used_bytes: u64,
    unpinned_used_bytes: u64,
}

#[derive(Debug, Default)]
struct Tier1RamCounters {
    pinned_allocations_total: AtomicU64,
    pinned_rejections_cap: AtomicU64,
    mlock_succeeded_total: AtomicU64,
    mlock_fallback_total: AtomicU64,
}

/// Thread-safe internal dual-zone Tier-1 Host RAM manager.
pub struct Tier1RamManager {
    config: Tier1RamConfig,
    budget: Mutex<Tier1RamBudgetState>,
    counters: Tier1RamCounters,
}

impl fmt::Debug for Tier1RamManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tier1RamManager")
            .field("config", &self.config)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl Tier1RamManager {
    /// Creates a new [`Tier1RamManager`] enforcing `pinned_cap_bytes <= total_budget_bytes`.
    #[must_use]
    pub fn new(mut config: Tier1RamConfig) -> Arc<Self> {
        if config.pinned_cap_bytes > config.total_budget_bytes {
            config.pinned_cap_bytes = config.total_budget_bytes;
        }
        Arc::new(Self {
            config,
            budget: Mutex::new(Tier1RamBudgetState::default()),
            counters: Tier1RamCounters::default(),
        })
    }

    /// Returns the configured hard cap on Pinned DMA/RDMA bytes.
    #[must_use]
    pub const fn pinned_cap_bytes(&self) -> u64 {
        self.config.pinned_cap_bytes
    }

    /// Returns the configured unpinned elastic pool budget in bytes.
    #[must_use]
    pub const fn unpinned_budget_bytes(&self) -> u64 {
        self.config.unpinned_budget_bytes()
    }

    /// Captures a point-in-time accounting snapshot.
    #[must_use]
    pub fn stats(&self) -> Tier1RamStatsSnapshot {
        let guard = self
            .budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Tier1RamStatsSnapshot {
            total_budget_bytes: self.config.total_budget_bytes,
            pinned_cap_bytes: self.config.pinned_cap_bytes,
            pinned_used_bytes: guard.pinned_used_bytes,
            unpinned_budget_bytes: self.config.unpinned_budget_bytes(),
            unpinned_used_bytes: guard.unpinned_used_bytes,
            pinned_allocations_total: self
                .counters
                .pinned_allocations_total
                .load(Ordering::Relaxed),
            pinned_rejections_cap: self.counters.pinned_rejections_cap.load(Ordering::Relaxed),
            mlock_succeeded_total: self.counters.mlock_succeeded_total.load(Ordering::Relaxed),
            mlock_fallback_total: self.counters.mlock_fallback_total.load(Ordering::Relaxed),
        }
    }

    /// Allocates a zero-initialized buffer from the hard-capped Pinned DMA/RDMA slab.
    ///
    /// Fails closed with [`Tier1RamError::PinnedCapExceeded`] if `pinned_used + len > pinned_cap`
    /// (`INV-S32`). Releasing the returned [`PinnedSlabGuard`] automatically returns capacity.
    ///
    /// # Errors
    ///
    /// Returns [`Tier1RamError`] if `len == 0`, the pinned hard cap would be exceeded, or
    /// underlying OS allocation / device registration fails.
    pub fn alloc_pinned(self: &Arc<Self>, len: usize) -> Result<PinnedSlabGuard, Tier1RamError> {
        if len == 0 {
            return Err(Tier1RamError::ZeroSize);
        }
        let req_u64 = u64::try_from(len)
            .map_err(|_| Tier1RamError::AllocationFailed("allocation size overflows u64".into()))?;

        // Reserve against hard cap atomically BEFORE touching OS memory.
        {
            let mut guard = self
                .budget
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(next_used) = evaluate_pinned_slab_alloc(
                guard.pinned_used_bytes,
                self.config.pinned_cap_bytes,
                req_u64,
            ) else {
                self.counters
                    .pinned_rejections_cap
                    .fetch_add(1, Ordering::Relaxed);
                return Err(Tier1RamError::PinnedCapExceeded {
                    requested: req_u64,
                    used: guard.pinned_used_bytes,
                    cap: self.config.pinned_cap_bytes,
                });
            };
            guard.pinned_used_bytes = next_used;
        }

        let backing = match PinnedBacking::allocate(len, self.config.try_mlock) {
            Ok(b) => b,
            Err(err) => {
                self.release_pinned_bytes(req_u64);
                return Err(Tier1RamError::AllocationFailed(err));
            }
        };

        if backing.mlock_active() {
            self.counters
                .mlock_succeeded_total
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.counters
                .mlock_fallback_total
                .fetch_add(1, Ordering::Relaxed);
        }

        let ptr_addr = backing.as_slice().as_ptr() as usize;
        let rdma_lkey = if let Some(registrar) = &self.config.registrar {
            match registrar.register_pinned(ptr_addr, len) {
                Ok(lkey) => lkey,
                Err(err) => {
                    drop(backing);
                    self.release_pinned_bytes(req_u64);
                    return Err(Tier1RamError::AllocationFailed(err));
                }
            }
        } else {
            None
        };

        self.counters
            .pinned_allocations_total
            .fetch_add(1, Ordering::Relaxed);

        Ok(PinnedSlabGuard {
            manager: Arc::clone(self),
            backing,
            reserved_bytes: req_u64,
            rdma_lkey,
        })
    }

    /// Reserves `bytes` in the reclaimable Unpinned Elastic Pool.
    ///
    /// # Errors
    ///
    /// Returns [`Tier1RamError::UnpinnedBudgetExceeded`] if the unpinned budget would be exceeded.
    pub fn reserve_unpinned(
        self: &Arc<Self>,
        bytes: u64,
    ) -> Result<UnpinnedPoolGuard, Tier1RamError> {
        if bytes == 0 {
            return Err(Tier1RamError::ZeroSize);
        }
        let unpinned_cap = self.config.unpinned_budget_bytes();
        let mut guard = self
            .budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(next_used) =
            evaluate_pinned_slab_alloc(guard.unpinned_used_bytes, unpinned_cap, bytes)
        else {
            return Err(Tier1RamError::UnpinnedBudgetExceeded {
                requested: bytes,
                used: guard.unpinned_used_bytes,
                cap: unpinned_cap,
            });
        };
        guard.unpinned_used_bytes = next_used;
        Ok(UnpinnedPoolGuard {
            manager: Arc::clone(self),
            reserved_bytes: bytes,
        })
    }

    fn release_pinned_bytes(&self, bytes: u64) {
        let mut guard = self
            .budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.pinned_used_bytes = guard.pinned_used_bytes.saturating_sub(bytes);
    }

    fn release_unpinned_bytes(&self, bytes: u64) {
        let mut guard = self
            .budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.unpinned_used_bytes = guard.unpinned_used_bytes.saturating_sub(bytes);
    }
}

/// RAII handle to a hard-capped Tier-1 Pinned DMA/RDMA slab allocation.
pub struct PinnedSlabGuard {
    manager: Arc<Tier1RamManager>,
    backing: PinnedBacking,
    reserved_bytes: u64,
    rdma_lkey: Option<u32>,
}

impl fmt::Debug for PinnedSlabGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedSlabGuard")
            .field("reserved_bytes", &self.reserved_bytes)
            .field("mlock_active", &self.mlock_active())
            .field("rdma_lkey", &self.rdma_lkey)
            .finish_non_exhaustive()
    }
}

impl PinnedSlabGuard {
    /// Returns `true` when OS `mlock(2)` actively pinned the physical pages in RAM.
    #[must_use]
    pub const fn mlock_active(&self) -> bool {
        self.backing.mlock_active()
    }

    /// Returns the optional RDMA `lkey` registered on this slab.
    #[must_use]
    pub const fn rdma_lkey(&self) -> Option<u32> {
        self.rdma_lkey
    }

    /// Returns a zero-copy [`MemoryRegion`] descriptor for DMA/RDMA/BulkMemory staging.
    #[must_use]
    pub fn as_memory_region(&self) -> MemoryRegion {
        let mut region =
            MemoryRegion::from_host_slice(self.backing.as_slice(), MemoryDeviceKind::HostPinned);
        if let Some(lkey) = self.rdma_lkey {
            region = region.with_rdma_lkey(lkey);
        }
        region
    }
}

impl Deref for PinnedSlabGuard {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.backing.as_slice()
    }
}

impl DerefMut for PinnedSlabGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.backing.as_mut_slice()
    }
}

impl Drop for PinnedSlabGuard {
    fn drop(&mut self) {
        if let Some(registrar) = &self.manager.config.registrar {
            let ptr_addr = self.backing.as_slice().as_ptr() as usize;
            let len = self.backing.as_slice().len();
            registrar.unregister_pinned(ptr_addr, len);
        }
        self.manager.release_pinned_bytes(self.reserved_bytes);
    }
}

/// RAII budget reservation in the reclaimable Unpinned Elastic Pool.
#[derive(Debug)]
pub struct UnpinnedPoolGuard {
    manager: Arc<Tier1RamManager>,
    reserved_bytes: u64,
}

impl UnpinnedPoolGuard {
    /// Bytes reserved by this guard.
    #[must_use]
    pub const fn reserved_bytes(&self) -> u64 {
        self.reserved_bytes
    }
}

impl Drop for UnpinnedPoolGuard {
    fn drop(&mut self) {
        self.manager.release_unpinned_bytes(self.reserved_bytes);
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod linux_pinned {
    use super::PINNED_SLAB_ALIGNMENT;

    pub(super) struct PinnedBacking {
        ptr: *mut u8,
        len: usize,
        map_len: usize,
        mlocked: bool,
    }

    // SAFETY: `PinnedBacking` owns a unique anonymous `mmap` region with exclusive access.
    unsafe impl Send for PinnedBacking {}
    // SAFETY: Immutable references only expose `&[u8]` reads; mutation requires `&mut self`.
    unsafe impl Sync for PinnedBacking {}

    impl PinnedBacking {
        pub(super) fn allocate(len: usize, try_mlock: bool) -> Result<Self, String> {
            let map_len = len
                .checked_add(PINNED_SLAB_ALIGNMENT - 1)
                .map(|v| v & !(PINNED_SLAB_ALIGNMENT - 1))
                .ok_or_else(|| "pinned slab size overflow".to_owned())?
                .max(PINNED_SLAB_ALIGNMENT);

            // SAFETY: Anonymous private RW mapping with zeroed pages from the kernel.
            let raw = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    map_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if raw == libc::MAP_FAILED {
                return Err(format!(
                    "mmap({map_len}) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }

            let mut mlocked = false;
            if try_mlock {
                // SAFETY: `raw` is a valid page-aligned mapping of `map_len` bytes.
                if unsafe { libc::mlock(raw, map_len) } == 0 {
                    mlocked = true;
                }
            }

            Ok(Self {
                ptr: raw.cast::<u8>(),
                len,
                map_len,
                mlocked,
            })
        }

        pub(super) const fn mlock_active(&self) -> bool {
            self.mlocked
        }

        pub(super) fn as_slice(&self) -> &[u8] {
            // SAFETY: `ptr` is valid and zero-initialized for `len <= map_len` bytes until Drop.
            unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
        }

        pub(super) fn as_mut_slice(&mut self) -> &mut [u8] {
            // SAFETY: `&mut self` guarantees exclusive access to `ptr[..len]`.
            unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
        }
    }

    impl Drop for PinnedBacking {
        fn drop(&mut self) {
            if self.mlocked {
                // SAFETY: Matches the exact `(ptr, map_len)` previously locked with `mlock`.
                let _ = unsafe { libc::munlock(self.ptr.cast::<libc::c_void>(), self.map_len) };
            }
            // SAFETY: Matches the exact `(ptr, map_len)` returned by `mmap`.
            let _ = unsafe { libc::munmap(self.ptr.cast::<libc::c_void>(), self.map_len) };
        }
    }
}

#[cfg(target_os = "linux")]
use linux_pinned::PinnedBacking;

#[cfg(not(target_os = "linux"))]
struct PinnedBacking {
    buf: Vec<u8>,
}

#[cfg(not(target_os = "linux"))]
impl PinnedBacking {
    fn allocate(len: usize, _try_mlock: bool) -> Result<Self, String> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(len)
            .map_err(|e| format!("failed to reserve {len} bytes: {e}"))?;
        buf.resize(len, 0);
        Ok(Self { buf })
    }

    #[allow(clippy::unused_self)]
    const fn mlock_active(&self) -> bool {
        false
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    struct MockRegistrar {
        registered: AtomicUsize,
        unregistered: AtomicUsize,
        fail_next: AtomicUsize,
    }

    impl DeviceMemoryRegistrar for MockRegistrar {
        fn register_pinned(&self, _ptr_addr: usize, _len: usize) -> Result<Option<u32>, String> {
            if self.fail_next.load(Ordering::Relaxed) > 0 {
                return Err("mock cudaHostRegister failed".to_owned());
            }
            let n = self.registered.fetch_add(1, Ordering::Relaxed) + 1;
            Ok(Some(0xA000 + u32::try_from(n).unwrap_or(0)))
        }

        fn unregister_pinned(&self, _ptr_addr: usize, _len: usize) {
            self.unregistered.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn pinned_slab_enforces_hard_cap_and_reclaims_on_drop() {
        let cfg = Tier1RamConfig::from_total_and_percent(10 * 1024 * 1024, 20);
        assert_eq!(cfg.pinned_cap_bytes, 2 * 1024 * 1024);
        assert_eq!(cfg.unpinned_budget_bytes(), 8 * 1024 * 1024);

        let mgr = Tier1RamManager::new(cfg);
        assert_eq!(mgr.alloc_pinned(0).unwrap_err(), Tier1RamError::ZeroSize);

        let mut slab1 = mgr.alloc_pinned(1024 * 1024).expect("alloc 1 MiB");
        slab1[0] = 0xAB;
        slab1[1024 * 1024 - 1] = 0xCD;
        assert_eq!(mgr.stats().pinned_used_bytes, 1024 * 1024);
        let region = slab1.as_memory_region();
        assert_eq!(region.device_kind, MemoryDeviceKind::HostPinned);
        assert_eq!(region.len, 1024 * 1024);
        assert_ne!(region.ptr_addr, 0);

        let slab2 = mgr.alloc_pinned(1024 * 1024).expect("alloc 2nd MiB at cap");
        assert_eq!(mgr.stats().pinned_used_bytes, 2 * 1024 * 1024);

        // Over-cap fails closed without OOM or corrupting existing slabs.
        let err = mgr.alloc_pinned(4096).unwrap_err();
        assert!(matches!(err, Tier1RamError::PinnedCapExceeded { .. }));
        assert_eq!(mgr.stats().pinned_rejections_cap, 1);

        drop(slab1);
        assert_eq!(mgr.stats().pinned_used_bytes, 1024 * 1024);
        let slab3 = mgr.alloc_pinned(1024 * 1024).expect("re-alloc after drop");
        drop(slab2);
        drop(slab3);
        assert_eq!(mgr.stats().pinned_used_bytes, 0);
    }

    #[test]
    fn device_registrar_and_unpinned_pool_accounting() {
        let reg = Arc::new(MockRegistrar {
            registered: AtomicUsize::new(0),
            unregistered: AtomicUsize::new(0),
            fail_next: AtomicUsize::new(0),
        });
        let mut cfg = Tier1RamConfig::from_total_and_percent(100_000, 20);
        cfg.registrar = Some(reg.clone());
        let mgr = Tier1RamManager::new(cfg);

        let slab = mgr.alloc_pinned(8192).expect("alloc with registrar");
        assert_eq!(slab.rdma_lkey(), Some(0xA001));
        assert_eq!(slab.as_memory_region().rdma_lkey, Some(0xA001));
        drop(slab);
        assert_eq!(reg.registered.load(Ordering::Relaxed), 1);
        assert_eq!(reg.unregistered.load(Ordering::Relaxed), 1);
        assert_eq!(mgr.stats().pinned_used_bytes, 0);

        // Registrar error rolls back pinned budget cleanly.
        reg.fail_next.store(1, Ordering::Relaxed);
        assert!(matches!(
            mgr.alloc_pinned(4096).unwrap_err(),
            Tier1RamError::AllocationFailed(_)
        ));
        assert_eq!(mgr.stats().pinned_used_bytes, 0);

        // Unpinned elastic pool tracks and reclaims independently.
        let u1 = mgr.reserve_unpinned(50_000).expect("reserve 50k");
        assert_eq!(u1.reserved_bytes(), 50_000);
        assert!(matches!(
            mgr.reserve_unpinned(40_000).unwrap_err(),
            Tier1RamError::UnpinnedBudgetExceeded { .. }
        ));
        drop(u1);
        assert_eq!(mgr.stats().unpinned_used_bytes, 0);
    }
}
