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

use std::collections::VecDeque;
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
    pub warm_pool_bytes: u64,
    pub warm_pool_slabs: u64,
    pub unpinned_budget_bytes: u64,
    pub unpinned_used_bytes: u64,
    pub pinned_allocations_total: u64,
    pub pinned_rejections_cap: u64,
    pub warm_pool_hits_total: u64,
    pub warm_pool_evictions_total: u64,
    pub mlock_succeeded_total: u64,
    pub mlock_fallback_total: u64,
}

struct ParkedPinnedSlab {
    backing: PinnedBacking,
    len: usize,
    reserved_bytes: u64,
    rdma_lkey: Option<u32>,
}

#[derive(Default)]
struct Tier1RamBudgetState {
    pinned_used_bytes: u64,
    warm_pool_bytes: u64,
    warm_pool: VecDeque<ParkedPinnedSlab>,
    unpinned_used_bytes: u64,
}

#[derive(Debug, Default)]
struct Tier1RamCounters {
    pinned_allocations_total: AtomicU64,
    pinned_rejections_cap: AtomicU64,
    warm_pool_hits_total: AtomicU64,
    warm_pool_evictions_total: AtomicU64,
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
            warm_pool_bytes: guard.warm_pool_bytes,
            warm_pool_slabs: u64::try_from(guard.warm_pool.len()).unwrap_or(u64::MAX),
            unpinned_budget_bytes: self.config.unpinned_budget_bytes(),
            unpinned_used_bytes: guard.unpinned_used_bytes,
            pinned_allocations_total: self
                .counters
                .pinned_allocations_total
                .load(Ordering::Relaxed),
            pinned_rejections_cap: self.counters.pinned_rejections_cap.load(Ordering::Relaxed),
            warm_pool_hits_total: self.counters.warm_pool_hits_total.load(Ordering::Relaxed),
            warm_pool_evictions_total: self
                .counters
                .warm_pool_evictions_total
                .load(Ordering::Relaxed),
            mlock_succeeded_total: self.counters.mlock_succeeded_total.load(Ordering::Relaxed),
            mlock_fallback_total: self.counters.mlock_fallback_total.load(Ordering::Relaxed),
        }
    }

    /// Allocates a zero-initialized buffer from the hard-capped Pinned DMA/RDMA slab.
    ///
    /// Reuses an already-`mlock`ed and device-registered slab from the bounded warm pool
    /// in O(1) when an exact-size match is available, zero-filling it for fail-closed
    /// multi-tenant isolation. Fails closed with [`Tier1RamError::PinnedCapExceeded`] if
    /// `pinned_used + len > pinned_cap` (`INV-S32`).
    ///
    /// # Errors
    ///
    /// Returns [`Tier1RamError`] if `len == 0`, the pinned hard cap would be exceeded, or
    /// underlying OS allocation / device registration fails.
    pub fn alloc_pinned(self: &Arc<Self>, len: usize) -> Result<PinnedSlabGuard, Tier1RamError> {
        self.alloc_pinned_inner(len, true)
    }

    /// Allocates a buffer from the hard-capped Pinned DMA/RDMA slab for callers that
    /// immediately overwrite every byte (e.g. GPU `cuMemcpyDtoHAsync` or full-buffer copy),
    /// skipping redundant CPU zero-fill on warm-pool reuse (Issue #270).
    ///
    /// Fresh OS allocations are still kernel zero-initialized. Enforces the exact same
    /// `INV-S32` hard cap and automatic warm-pool recycling on drop as [`Self::alloc_pinned`].
    ///
    /// # Errors
    ///
    /// Returns [`Tier1RamError`] if `len == 0`, the pinned hard cap would be exceeded, or
    /// underlying OS allocation / device registration fails.
    pub fn alloc_pinned_for_overwrite(
        self: &Arc<Self>,
        len: usize,
    ) -> Result<PinnedSlabGuard, Tier1RamError> {
        self.alloc_pinned_inner(len, false)
    }

    /// Pre-warms `count` page-locked, device-registered slabs of `slab_len` bytes directly
    /// into the bounded warm recycle pool off the critical evacuation path (Issue #270).
    ///
    /// Enforces `INV-S32` (`pinned_used_bytes + warm_pool_bytes <= pinned_cap_bytes`) fail-closed
    /// before touching OS memory for each slab.
    ///
    /// # Errors
    ///
    /// Returns [`Tier1RamError`] if `slab_len == 0`, the hard pinned cap would be exceeded, or
    /// OS allocation / device registration fails.
    pub fn prewarm_pinned_slabs(
        self: &Arc<Self>,
        slab_len: usize,
        count: usize,
    ) -> Result<usize, Tier1RamError> {
        if slab_len == 0 {
            return Err(Tier1RamError::ZeroSize);
        }
        let req_u64 = u64::try_from(slab_len)
            .map_err(|_| Tier1RamError::AllocationFailed("allocation size overflows u64".into()))?;
        let mut warmed = 0_usize;

        for _ in 0..count {
            {
                let mut guard = self
                    .budget
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let resident = guard
                    .pinned_used_bytes
                    .saturating_add(guard.warm_pool_bytes);
                if evaluate_pinned_slab_alloc(resident, self.config.pinned_cap_bytes, req_u64)
                    .is_none()
                {
                    self.counters
                        .pinned_rejections_cap
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(Tier1RamError::PinnedCapExceeded {
                        requested: req_u64,
                        used: resident,
                        cap: self.config.pinned_cap_bytes,
                    });
                }
                guard.warm_pool_bytes = guard.warm_pool_bytes.saturating_add(req_u64);
            }

            let parked = match self.allocate_and_register_slab(slab_len, req_u64) {
                Ok(slab) => slab,
                Err(err) => {
                    let mut guard = self
                        .budget
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.warm_pool_bytes = guard.warm_pool_bytes.saturating_sub(req_u64);
                    return Err(err);
                }
            };

            let mut guard = self
                .budget
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.warm_pool.push_back(parked);
            warmed += 1;
        }

        Ok(warmed)
    }

    /// Unregisters and releases all parked slabs in the warm recycle pool back to the OS,
    /// returning the total bytes reclaimed.
    pub fn drain_warm_pool(&self) -> u64 {
        let (drained, freed_bytes) = {
            let mut guard = self
                .budget
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let drained: Vec<ParkedPinnedSlab> = guard.warm_pool.drain(..).collect();
            let freed = guard.warm_pool_bytes;
            guard.warm_pool_bytes = 0;
            (drained, freed)
        };
        for slab in drained {
            self.release_parked_slab(slab);
        }
        freed_bytes
    }

    fn alloc_pinned_inner(
        self: &Arc<Self>,
        len: usize,
        zero_on_reuse: bool,
    ) -> Result<PinnedSlabGuard, Tier1RamError> {
        if len == 0 {
            return Err(Tier1RamError::ZeroSize);
        }
        let req_u64 = u64::try_from(len)
            .map_err(|_| Tier1RamError::AllocationFailed("allocation size overflows u64".into()))?;

        // 1. Check warm recycle pool or reserve against hard cap atomically BEFORE OS syscalls.
        let (reused, evicted) = {
            let mut guard = self
                .budget
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            if let Some(pos) = guard.warm_pool.iter().position(|s| s.len == len)
                && let Some(parked) = guard.warm_pool.remove(pos)
            {
                guard.warm_pool_bytes = guard.warm_pool_bytes.saturating_sub(parked.reserved_bytes);
                guard.pinned_used_bytes = guard
                    .pinned_used_bytes
                    .saturating_add(parked.reserved_bytes);
                (Some(parked), Vec::new())
            } else {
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

                let mut evicted = Vec::new();
                while next_used.saturating_add(guard.warm_pool_bytes) > self.config.pinned_cap_bytes
                {
                    let Some(oldest) = guard.warm_pool.pop_front() else {
                        break;
                    };
                    guard.warm_pool_bytes =
                        guard.warm_pool_bytes.saturating_sub(oldest.reserved_bytes);
                    evicted.push(oldest);
                }
                guard.pinned_used_bytes = next_used;
                (None, evicted)
            }
        };

        // 2. Fast path: return recycled warm slab without mmap / mlock / device registration.
        if let Some(mut parked) = reused {
            if zero_on_reuse {
                parked.backing.as_mut_slice().fill(0);
            }
            self.counters
                .pinned_allocations_total
                .fetch_add(1, Ordering::Relaxed);
            self.counters
                .warm_pool_hits_total
                .fetch_add(1, Ordering::Relaxed);
            return Ok(PinnedSlabGuard {
                manager: Arc::clone(self),
                backing: Some(parked.backing),
                reserved_bytes: parked.reserved_bytes,
                rdma_lkey: parked.rdma_lkey,
            });
        }

        // 3. Evict excess warm slabs outside the budget mutex BEFORE allocating OS memory.
        if !evicted.is_empty() {
            let count = u64::try_from(evicted.len()).unwrap_or(u64::MAX);
            for slab in evicted {
                self.release_parked_slab(slab);
            }
            self.counters
                .warm_pool_evictions_total
                .fetch_add(count, Ordering::Relaxed);
        }

        // 4. Cold path: allocate OS pages + mlock + optional device registration.
        let parked = match self.allocate_and_register_slab(len, req_u64) {
            Ok(slab) => slab,
            Err(err) => {
                self.release_pinned_bytes(req_u64);
                return Err(err);
            }
        };

        self.counters
            .pinned_allocations_total
            .fetch_add(1, Ordering::Relaxed);

        Ok(PinnedSlabGuard {
            manager: Arc::clone(self),
            backing: Some(parked.backing),
            reserved_bytes: parked.reserved_bytes,
            rdma_lkey: parked.rdma_lkey,
        })
    }

    fn allocate_and_register_slab(
        &self,
        len: usize,
        reserved_bytes: u64,
    ) -> Result<ParkedPinnedSlab, Tier1RamError> {
        let backing = PinnedBacking::allocate(len, self.config.try_mlock)
            .map_err(Tier1RamError::AllocationFailed)?;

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
                    return Err(Tier1RamError::AllocationFailed(err));
                }
            }
        } else {
            None
        };

        Ok(ParkedPinnedSlab {
            backing,
            len,
            reserved_bytes,
            rdma_lkey,
        })
    }

    fn release_parked_slab(&self, slab: ParkedPinnedSlab) {
        if let Some(registrar) = &self.config.registrar {
            let ptr_addr = slab.backing.as_slice().as_ptr() as usize;
            let len = slab.backing.as_slice().len();
            registrar.unregister_pinned(ptr_addr, len);
        }
        drop(slab.backing);
    }

    fn recycle_pinned_slab(&self, slab: ParkedPinnedSlab) {
        let mut guard = self
            .budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.pinned_used_bytes = guard.pinned_used_bytes.saturating_sub(slab.reserved_bytes);
        guard.warm_pool_bytes = guard.warm_pool_bytes.saturating_add(slab.reserved_bytes);
        guard.warm_pool.push_back(slab);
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

impl Drop for Tier1RamManager {
    fn drop(&mut self) {
        let _ = self.drain_warm_pool();
    }
}

/// RAII handle to a hard-capped Tier-1 Pinned DMA/RDMA slab allocation.
pub struct PinnedSlabGuard {
    manager: Arc<Tier1RamManager>,
    backing: Option<PinnedBacking>,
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
    fn backing_ref(&self) -> &PinnedBacking {
        self.backing
            .as_ref()
            .expect("pinned slab backing is always present before Drop")
    }

    fn backing_mut(&mut self) -> &mut PinnedBacking {
        self.backing
            .as_mut()
            .expect("pinned slab backing is always present before Drop")
    }

    /// Returns `true` when OS `mlock(2)` actively pinned the physical pages in RAM.
    #[must_use]
    pub fn mlock_active(&self) -> bool {
        self.backing_ref().mlock_active()
    }

    /// Returns the optional RDMA `lkey` registered on this slab.
    #[must_use]
    pub const fn rdma_lkey(&self) -> Option<u32> {
        self.rdma_lkey
    }

    /// Returns a zero-copy [`MemoryRegion`] descriptor for DMA/RDMA/BulkMemory staging.
    #[must_use]
    pub fn as_memory_region(&self) -> MemoryRegion {
        let mut region = MemoryRegion::from_host_slice(
            self.backing_ref().as_slice(),
            MemoryDeviceKind::HostPinned,
        );
        if let Some(lkey) = self.rdma_lkey {
            region = region.with_rdma_lkey(lkey);
        }
        region
    }
}

impl Deref for PinnedSlabGuard {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.backing_ref().as_slice()
    }
}

impl DerefMut for PinnedSlabGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.backing_mut().as_mut_slice()
    }
}

impl Drop for PinnedSlabGuard {
    fn drop(&mut self) {
        if let Some(backing) = self.backing.take() {
            let len = backing.as_slice().len();
            self.manager.recycle_pinned_slab(ParkedPinnedSlab {
                backing,
                len,
                reserved_bytes: self.reserved_bytes,
                rdma_lkey: self.rdma_lkey,
            });
        }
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
        unregistered_regions: Mutex<Vec<(usize, usize)>>,
        fail_next: AtomicUsize,
    }

    impl MockRegistrar {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                registered: AtomicUsize::new(0),
                unregistered: AtomicUsize::new(0),
                unregistered_regions: Mutex::new(Vec::new()),
                fail_next: AtomicUsize::new(0),
            })
        }

        fn unregistered_regions(&self) -> Vec<(usize, usize)> {
            self.unregistered_regions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    impl DeviceMemoryRegistrar for MockRegistrar {
        fn register_pinned(&self, _ptr_addr: usize, _len: usize) -> Result<Option<u32>, String> {
            if self.fail_next.load(Ordering::Relaxed) > 0 {
                return Err("mock cudaHostRegister failed".to_owned());
            }
            let n = self.registered.fetch_add(1, Ordering::Relaxed) + 1;
            Ok(Some(0xA000 + u32::try_from(n).unwrap_or(0)))
        }

        fn unregister_pinned(&self, ptr_addr: usize, len: usize) {
            self.unregistered.fetch_add(1, Ordering::Relaxed);
            self.unregistered_regions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((ptr_addr, len));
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
        let reg = MockRegistrar::new();
        let mut cfg = Tier1RamConfig::from_total_and_percent(100_000, 20);
        cfg.registrar = Some(reg.clone());
        let mgr = Tier1RamManager::new(cfg);

        assert_eq!(
            mgr.alloc_pinned_for_overwrite(0).unwrap_err(),
            Tier1RamError::ZeroSize
        );
        assert_eq!(mgr.drain_warm_pool(), 0);

        let mut slab = mgr.alloc_pinned(8192).expect("alloc with registrar");
        let first_ptr = slab.as_memory_region().ptr_addr;
        let first_mlock_active = slab.mlock_active();
        slab[0] = 0xEF;
        assert_eq!(slab.rdma_lkey(), Some(0xA001));
        assert_eq!(slab.as_memory_region().rdma_lkey, Some(0xA001));
        assert_eq!(mgr.stats().pinned_allocations_total, 1);
        assert_eq!(first_mlock_active, mgr.stats().mlock_succeeded_total == 1);
        assert_eq!(!first_mlock_active, mgr.stats().mlock_fallback_total == 1);
        let cold_mlock_ops = mgr.stats().mlock_succeeded_total + mgr.stats().mlock_fallback_total;
        assert_eq!(cold_mlock_ops, 1);
        drop(slab);
        // Dropped slab recycles into the warm pool without unregistering or unmapping.
        assert_eq!(reg.registered.load(Ordering::Relaxed), 1);
        assert_eq!(reg.unregistered.load(Ordering::Relaxed), 0);
        assert_eq!(mgr.stats().pinned_used_bytes, 0);
        assert_eq!(mgr.stats().warm_pool_bytes, 8192);
        assert_eq!(mgr.stats().warm_pool_slabs, 1);

        // Next `alloc_pinned(8192)` reuses the exact same registered slab and zero-fills it.
        let mut reused = mgr.alloc_pinned(8192).expect("warm reuse");
        assert_eq!(reused.as_memory_region().ptr_addr, first_ptr);
        assert_eq!(reused.mlock_active(), first_mlock_active);
        assert_eq!(reused.rdma_lkey(), Some(0xA001));
        assert_eq!(reused[0], 0);
        assert_eq!(reg.registered.load(Ordering::Relaxed), 1);
        assert_eq!(mgr.stats().pinned_allocations_total, 2);
        assert_eq!(mgr.stats().warm_pool_hits_total, 1);
        assert_eq!(
            mgr.stats().mlock_succeeded_total + mgr.stats().mlock_fallback_total,
            1
        );
        reused[0] = 0x77;
        drop(reused);

        // Disabling `try_mlock` explicitly reports `mlock_active() == false` and counts fallback.
        let mut no_mlock_cfg = Tier1RamConfig::from_total_and_percent(100_000, 20);
        no_mlock_cfg.try_mlock = false;
        let no_mlock_mgr = Tier1RamManager::new(no_mlock_cfg);
        let no_mlock_slab = no_mlock_mgr.alloc_pinned(4096).expect("alloc no mlock");
        assert!(!no_mlock_slab.mlock_active());
        assert_eq!(no_mlock_mgr.stats().mlock_succeeded_total, 0);
        assert_eq!(no_mlock_mgr.stats().mlock_fallback_total, 1);
        drop(no_mlock_slab);

        // `alloc_pinned_for_overwrite` reuses the slab without redundant CPU zeroing.
        let overwrite = mgr
            .alloc_pinned_for_overwrite(8192)
            .expect("warm overwrite reuse");
        assert_eq!(overwrite.as_memory_region().ptr_addr, first_ptr);
        assert_eq!(overwrite[0], 0x77);
        assert_eq!(mgr.stats().pinned_allocations_total, 3);
        assert_eq!(mgr.stats().warm_pool_hits_total, 2);
        drop(overwrite);

        // Explicit `drain_warm_pool` unregisters the exact (ptr, len) and reclaims all parked slabs.
        assert_eq!(mgr.drain_warm_pool(), 8192);
        assert_eq!(reg.unregistered.load(Ordering::Relaxed), 1);
        assert_eq!(reg.unregistered_regions(), vec![(first_ptr, 8192)]);
        assert_eq!(mgr.stats().warm_pool_bytes, 0);
        assert_eq!(mgr.stats().warm_pool_slabs, 0);

        // Registrar error rolls back pinned budget cleanly.
        reg.fail_next.store(1, Ordering::Relaxed);
        assert!(matches!(
            mgr.alloc_pinned(4096).unwrap_err(),
            Tier1RamError::AllocationFailed(_)
        ));
        assert_eq!(mgr.stats().pinned_used_bytes, 0);
        assert_eq!(mgr.stats().warm_pool_bytes, 0);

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

    #[test]
    fn warm_pool_prewarms_evicts_fifo_under_inv_s32_and_unregisters_on_manager_drop() {
        let reg = MockRegistrar::new();
        let mut cfg = Tier1RamConfig::from_total_and_percent(100_000, 20);
        assert_eq!(cfg.pinned_cap_bytes, 20_000);
        cfg.registrar = Some(reg.clone());
        let mgr = Tier1RamManager::new(cfg);

        assert_eq!(
            mgr.prewarm_pinned_slabs(0, 1).unwrap_err(),
            Tier1RamError::ZeroSize
        );
        assert_eq!(mgr.prewarm_pinned_slabs(8192, 0).expect("zero count"), 0);

        // Registrar failure during `prewarm_pinned_slabs` rolls back `warm_pool_bytes` cleanly.
        reg.fail_next.store(1, Ordering::Relaxed);
        assert!(matches!(
            mgr.prewarm_pinned_slabs(4096, 1).unwrap_err(),
            Tier1RamError::AllocationFailed(_)
        ));
        assert_eq!(mgr.stats().warm_pool_bytes, 0);
        assert_eq!(mgr.stats().warm_pool_slabs, 0);
        reg.fail_next.store(0, Ordering::Relaxed);

        // Pre-warm two 6000-byte slabs and verify active `pinned_used_bytes` counts toward INV-S32.
        assert_eq!(mgr.prewarm_pinned_slabs(6000, 2).expect("prewarm 2"), 2);
        assert_eq!(mgr.stats().warm_pool_bytes, 12_000);
        assert_eq!(mgr.stats().warm_pool_slabs, 2);
        assert_eq!(mgr.stats().pinned_used_bytes, 0);
        assert_eq!(reg.registered.load(Ordering::Relaxed), 2);

        // Exact-cap cold allocation (`8000 + 12_000 == 20_000`) causes ZERO evictions (`>` not `>=`).
        let exact_fit = mgr.alloc_pinned(8000).expect("exact cap fit");
        assert_eq!(mgr.stats().pinned_used_bytes, 8000);
        assert_eq!(mgr.stats().warm_pool_bytes, 12_000);
        assert_eq!(mgr.stats().warm_pool_evictions_total, 0);

        // Pre-warming while `pinned_used_bytes + warm_pool_bytes == cap` fails closed & counts rejection.
        let err = mgr.prewarm_pinned_slabs(4096, 1).unwrap_err();
        assert_eq!(
            err,
            Tier1RamError::PinnedCapExceeded {
                requested: 4096,
                used: 20_000,
                cap: 20_000,
            }
        );
        assert_eq!(mgr.stats().pinned_rejections_cap, 1);
        assert_eq!(mgr.stats().warm_pool_bytes, 12_000);
        assert_eq!(mgr.stats().warm_pool_slabs, 2);

        // Park the 8000-byte slab (now warm pool is `[6000_a, 6000_b, 8000]` = 20_000) and verify
        // exact-size lookup matches at a non-zero index (`8000` at index 2).
        let exact_ptr = exact_fit.as_memory_region().ptr_addr;
        drop(exact_fit);
        assert_eq!(mgr.stats().warm_pool_bytes, 20_000);
        assert_eq!(mgr.stats().warm_pool_slabs, 3);
        let reused_8000 = mgr.alloc_pinned(8000).expect("reuse 8000 at index 2");
        assert_eq!(reused_8000.as_memory_region().ptr_addr, exact_ptr);
        assert_eq!(mgr.stats().warm_pool_bytes, 12_000);
        assert_eq!(mgr.stats().warm_pool_slabs, 2);
        drop(reused_8000);
        assert_eq!(mgr.drain_warm_pool(), 20_000);
        assert_eq!(reg.unregistered.load(Ordering::Relaxed), 3);

        // Partial FIFO eviction: park `[6000 (A), 6000 (B)]`, then allocate `14_000` (cap `20_000`).
        // Must evict ONLY the oldest slab `A` so `14_000 + 6000 == 20_000`, keeping `B` warm.
        let slab_a = mgr.alloc_pinned(6000).expect("alloc A");
        let slab_b = mgr.alloc_pinned(6000).expect("alloc B");
        let ptr_a = slab_a.as_memory_region().ptr_addr;
        let ptr_b = slab_b.as_memory_region().ptr_addr;
        drop(slab_a);
        drop(slab_b);
        assert_eq!(mgr.stats().warm_pool_bytes, 12_000);

        let big = mgr.alloc_pinned(14_000).expect("partial FIFO eviction");
        assert_eq!(mgr.stats().pinned_used_bytes, 14_000);
        assert_eq!(mgr.stats().warm_pool_bytes, 6000);
        assert_eq!(mgr.stats().warm_pool_slabs, 1);
        assert_eq!(mgr.stats().warm_pool_evictions_total, 1);
        assert_eq!(
            reg.unregistered_regions().last().copied(),
            Some((ptr_a, 6000))
        );
        drop(big);
        assert_eq!(mgr.stats().warm_pool_bytes, 20_000);

        // Re-allocating 6000 must return the surviving slab `B` (FIFO preserved `B` over `A`).
        let reused_b = mgr.alloc_pinned(6000).expect("reuse surviving slab B");
        assert_eq!(reused_b.as_memory_region().ptr_addr, ptr_b);
        drop(reused_b);

        // Dropping the manager cleanly unregisters all remaining parked slabs (`B` + `big`).
        let unreg_before_drop = reg.unregistered.load(Ordering::Relaxed);
        drop(mgr);
        assert_eq!(
            reg.unregistered.load(Ordering::Relaxed),
            unreg_before_drop + 2
        );
    }
}
