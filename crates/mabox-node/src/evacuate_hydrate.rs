//! Unified domain-agnostic `Evacuate <-> Hydrate` workload migration coordinator and
//! runtime driver implementations (`L2 gVisor GPU`, `L1 crun`, `L3 Firecracker BulkMemory`,
//! and `Batch / mabox duck`, Issue #232, `INV-S33`, `INV-L20`).
//!
//! All lifecycle safety invariants are delegated directly to the ILVM-verified pure
//! Sans-I/O [`EvacuateHydrateFsm`], keeping zero LLM/RL/PyTorch concepts in control logic.

use std::collections::HashMap;
use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::evacuate_hydrate::{
    EvacuateHydrateEvent, EvacuateHydrateFsm, EvacuateHydratePhase, EvacuateHydrateState,
    PureEvacuationTier,
};
use mabox_core::fsm::node::gpu_checkpoint::{
    GpuCheckpointEvent, GpuCheckpointFsm, GpuCheckpointPhase, GpuCheckpointState,
};
use mabox_protocol::{
    BulkPriorityClass, BulkTransportPreference, EvacuationProfile, EvacuationTier,
};
use mabox_storage::Tier2VolatileCacheStore;
use mabox_ublk::{PinnedSlabGuard, Tier1RamManager};

use crate::bulk_memory::{BulkMemoryClient, BulkPutItem, Tier1HotMemoryMap};

/// Opaque committed state manifest reference produced by `DrainState` and consumed by `Hydrate`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvacuationManifestRef {
    pub manifest_id: String,
    pub tier: EvacuationTier,
    pub state_bytes: u64,
    pub chunk_keys: Vec<String>,
    pub source_node: u32,
    pub lease_epoch: u64,
}

/// Timing & state receipt returned by [`EvacuateHydrateCoordinator::evacuate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvacuateReceipt {
    pub manifest_ref: EvacuationManifestRef,
    pub quiesce_ms: u64,
    pub drain_ms: u64,
    pub release_ms: u64,
    pub total_ms: u64,
}

/// Timing & ownership receipt returned by [`EvacuateHydrateCoordinator::hydrate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HydrateReceipt {
    pub target_node: u32,
    pub new_lease_epoch: u64,
    pub hydrate_ms: u64,
}

/// Error returned by [`EvacuateHydrateCoordinator`] operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EvacuateHydrateError {
    /// Rejected fail-closed by [`EvacuateHydrateFsm`] or [`EvacuationProfile`] validation.
    Rejected(String),
    /// Driver failed during `Quiesce` or `DrainState` and rolled back cleanly to `Active`.
    RolledBackToActive(String),
    /// Driver failed during `ReleaseCompute` and failed closed to `Failed` (`0` compute held).
    FailedClosed(String),
    /// Driver failed during `Hydrate` and rolled back cleanly to `Suspended` (`0` compute held).
    RolledBackToSuspended(String),
}

impl fmt::Display for EvacuateHydrateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(m) => write!(f, "evacuate/hydrate rejected: {m}"),
            Self::RolledBackToActive(m) => write!(f, "evacuate rolled back to Active: {m}"),
            Self::FailedClosed(m) => write!(f, "evacuate failed closed (0 compute held): {m}"),
            Self::RolledBackToSuspended(m) => write!(f, "hydrate rolled back to Suspended: {m}"),
        }
    }
}

impl std::error::Error for EvacuateHydrateError {}

/// Runtime-specific driver contract plugged into [`EvacuateHydrateCoordinator`].
pub trait EvacuationDriver: Send {
    /// Step 1: Drain in-flight ingress / quiesce guest or invoke cooperative hook.
    ///
    /// # Errors
    ///
    /// Returns an error if quiescing fails or exceeds `budget`.
    fn quiesce(&mut self, budget: Duration) -> Result<(), String>;

    /// Reverses Step 1 when `Quiesce` or `DrainState` fails (restores live ingress/execution).
    fn rollback_quiesce(&mut self);

    /// Step 2: Flush workload state to `target_tier` within `remaining_budget` and commit a
    /// durable/atomic [`EvacuationManifestRef`].
    ///
    /// # Errors
    ///
    /// Returns an error if flushing fails or exceeds `remaining_budget`.
    fn drain_state(
        &mut self,
        target_tier: EvacuationTier,
        remaining_budget: Duration,
        source_node: u32,
        lease_epoch: u64,
    ) -> Result<EvacuationManifestRef, String>;

    /// Step 3: Release physical GPU/CPU compute allocations and verify `held_gpu == 0 && held_cpu == 0`.
    ///
    /// # Errors
    ///
    /// Returns an error if compute release fails or verification still observes held compute.
    fn release_compute(&mut self) -> Result<(), String>;

    /// Step 4: Restore workload state from `manifest_ref` onto `target_node` and re-attach ingress.
    ///
    /// # Errors
    ///
    /// Returns an error if hydration fails.
    fn hydrate(
        &mut self,
        manifest_ref: &EvacuationManifestRef,
        target_node: u32,
    ) -> Result<(), String>;

    /// Releases any partially reserved compute slots on `target_node` after a failed `Hydrate`.
    fn rollback_hydrate(&mut self, target_node: u32);
}

const fn to_pure_tier(tier: EvacuationTier) -> PureEvacuationTier {
    match tier {
        EvacuationTier::Tier1Ram => PureEvacuationTier::Tier1Ram,
        EvacuationTier::Tier2Nvme => PureEvacuationTier::Tier2Nvme,
        EvacuationTier::Tier3Oss => PureEvacuationTier::Tier3Oss,
    }
}

/// Domain-agnostic 4-step `Evacuate <-> Hydrate` coordinator enforcing [`EvacuateHydrateFsm`].
pub struct EvacuateHydrateCoordinator<D: EvacuationDriver> {
    state: EvacuateHydrateState,
    profile: EvacuationProfile,
    manifest_ref: Option<EvacuationManifestRef>,
    driver: D,
}

impl<D: EvacuationDriver> EvacuateHydrateCoordinator<D> {
    /// Creates a new coordinator for an `Active` workload owned by `owner_node`.
    ///
    /// # Errors
    ///
    /// Returns [`EvacuateHydrateError::Rejected`] if `profile` fails validation.
    #[allow(clippy::similar_names)]
    pub fn new(
        owner_node: u32,
        required_gpu: u8,
        required_cpu: u8,
        profile: EvacuationProfile,
        driver: D,
    ) -> Result<Self, EvacuateHydrateError> {
        profile.validate().map_err(EvacuateHydrateError::Rejected)?;
        let state = EvacuateHydrateState::new_active(
            owner_node,
            required_gpu,
            required_cpu,
            profile.cross_node_hydrate,
        );
        Ok(Self {
            state,
            profile,
            manifest_ref: None,
            driver,
        })
    }

    /// Marks whether this workload is an individual rank inside an active Multi-Node Gang.
    pub fn set_in_active_gang(&mut self, active_gang: bool) {
        self.state.in_active_gang = active_gang;
    }

    /// Marks whether this workload holds `RdmaPassthrough` (mutually exclusive with GPU checkpoint).
    pub fn set_rdma_passthrough(&mut self, rdma: bool) {
        self.state.rdma_passthrough = rdma;
    }

    /// Current pure FSM state snapshot.
    #[must_use]
    pub const fn state(&self) -> EvacuateHydrateState {
        self.state
    }

    /// Current committed manifest reference when `Suspended` or hydrated.
    #[must_use]
    pub const fn manifest_ref(&self) -> Option<&EvacuationManifestRef> {
        self.manifest_ref.as_ref()
    }

    /// Mutable access to the underlying runtime driver.
    pub fn driver_mut(&mut self) -> &mut D {
        &mut self.driver
    }

    /// Executes Steps 1–3 (`Active -> Quiescing -> DrainingState -> ReleasingCompute -> Suspended`)
    /// strictly enforcing `profile.drain_budget_ms` and fail-safe rollback (`INV-S33`).
    ///
    /// # Errors
    ///
    /// Returns [`EvacuateHydrateError`] indicating fail-closed rejection, clean rollback to
    /// `Active`, or fail-closed transition to `Failed` with zero held compute.
    #[allow(clippy::too_many_lines)]
    pub fn evacuate(
        &mut self,
        target_tier: EvacuationTier,
    ) -> Result<EvacuateReceipt, EvacuateHydrateError> {
        let ep = self.state.lease_epoch;
        let source_node = self.state.owner_node;
        let supported = self.profile.supports_tier(target_tier);
        let budget = Duration::from_millis(self.profile.drain_budget_ms);

        let begin = EvacuateHydrateFsm::step(
            &self.state,
            &EvacuateHydrateEvent::BeginEvacuate {
                expected_epoch: ep,
                target_tier: to_pure_tier(target_tier),
                tier_supported: supported,
            },
        )
        .map_err(|e| EvacuateHydrateError::Rejected(e.to_owned()))?;
        self.state = begin.state;

        let t_start = Instant::now();
        // Step 1: Quiesce
        let t_q = Instant::now();
        if let Err(err) = self.driver.quiesce(budget) {
            self.driver.rollback_quiesce();
            if let Ok(rolled) = EvacuateHydrateFsm::step(
                &self.state,
                &EvacuateHydrateEvent::QuiesceFailed { expected_epoch: ep },
            ) {
                self.state = rolled.state;
            }
            return Err(EvacuateHydrateError::RolledBackToActive(err));
        }
        let quiesce_elapsed = t_q.elapsed();
        if quiesce_elapsed > budget {
            self.driver.rollback_quiesce();
            if let Ok(rolled) = EvacuateHydrateFsm::step(
                &self.state,
                &EvacuateHydrateEvent::QuiesceFailed { expected_epoch: ep },
            ) {
                self.state = rolled.state;
            }
            return Err(EvacuateHydrateError::RolledBackToActive(
                "quiesce exceeded drain_budget_ms".to_owned(),
            ));
        }
        self.state = EvacuateHydrateFsm::step(
            &self.state,
            &EvacuateHydrateEvent::QuiesceSucceeded { expected_epoch: ep },
        )
        .map_err(|e| EvacuateHydrateError::RolledBackToActive(e.to_owned()))?
        .state;

        // Step 2: DrainState
        let remaining = budget.saturating_sub(t_start.elapsed());
        let t_d = Instant::now();
        let manifest = match self
            .driver
            .drain_state(target_tier, remaining, source_node, ep)
        {
            Ok(m) if t_start.elapsed() <= budget => m,
            Ok(_) => {
                self.driver.rollback_quiesce();
                if let Ok(rolled) = EvacuateHydrateFsm::step(
                    &self.state,
                    &EvacuateHydrateEvent::DrainFailed { expected_epoch: ep },
                ) {
                    self.state = rolled.state;
                }
                return Err(EvacuateHydrateError::RolledBackToActive(
                    "drain_state exceeded drain_budget_ms".to_owned(),
                ));
            }
            Err(err) => {
                self.driver.rollback_quiesce();
                if let Ok(rolled) = EvacuateHydrateFsm::step(
                    &self.state,
                    &EvacuateHydrateEvent::DrainFailed { expected_epoch: ep },
                ) {
                    self.state = rolled.state;
                }
                return Err(EvacuateHydrateError::RolledBackToActive(err));
            }
        };
        let drain_elapsed = t_d.elapsed();
        self.manifest_ref = Some(manifest.clone());
        self.state = EvacuateHydrateFsm::step(
            &self.state,
            &EvacuateHydrateEvent::DrainSucceeded { expected_epoch: ep },
        )
        .map_err(|e| EvacuateHydrateError::RolledBackToActive(e.to_owned()))?
        .state;

        // Step 3: ReleaseCompute (verify held_gpu == 0 && held_cpu == 0)
        let t_r = Instant::now();
        if let Err(err) = self.driver.release_compute() {
            if let Ok(failed) = EvacuateHydrateFsm::step(
                &self.state,
                &EvacuateHydrateEvent::ReleaseComputeFailed { expected_epoch: ep },
            ) {
                self.state = failed.state;
            }
            return Err(EvacuateHydrateError::FailedClosed(err));
        }
        let release_elapsed = t_r.elapsed();
        self.state = EvacuateHydrateFsm::step(
            &self.state,
            &EvacuateHydrateEvent::ReleaseComputeSucceeded { expected_epoch: ep },
        )
        .map_err(|e| EvacuateHydrateError::FailedClosed(e.to_owned()))?
        .state;

        debug_assert_eq!(self.state.phase, EvacuateHydratePhase::Suspended);
        debug_assert_eq!(self.state.held_gpu, 0);
        debug_assert_eq!(self.state.held_cpu, 0);

        Ok(EvacuateReceipt {
            manifest_ref: manifest,
            quiesce_ms: u64::try_from(quiesce_elapsed.as_millis()).unwrap_or(u64::MAX),
            drain_ms: u64::try_from(drain_elapsed.as_millis()).unwrap_or(u64::MAX),
            release_ms: u64::try_from(release_elapsed.as_millis()).unwrap_or(u64::MAX),
            total_ms: u64::try_from(t_start.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    }

    /// Executes Step 4 (`Suspended -> Hydrating -> Active`) onto `target_node`, advancing
    /// monotonic `lease_epoch` and rolling back cleanly to `Suspended` on failure (`INV-S33`).
    ///
    /// # Errors
    ///
    /// Returns [`EvacuateHydrateError::Rejected`] on admission failure or
    /// [`EvacuateHydrateError::RolledBackToSuspended`] if driver hydration fails.
    pub fn hydrate(&mut self, target_node: u32) -> Result<HydrateReceipt, EvacuateHydrateError> {
        let ep = self.state.lease_epoch;
        let begin = EvacuateHydrateFsm::step(
            &self.state,
            &EvacuateHydrateEvent::BeginHydrate {
                expected_epoch: ep,
                target_node,
            },
        )
        .map_err(|e| EvacuateHydrateError::Rejected(e.to_owned()))?;
        self.state = begin.state;

        let Some(manifest) = self.manifest_ref.clone() else {
            self.driver.rollback_hydrate(target_node);
            let _ = EvacuateHydrateFsm::step(
                &self.state,
                &EvacuateHydrateEvent::HydrateFailed { expected_epoch: ep },
            )
            .map(|o| self.state = o.state);
            return Err(EvacuateHydrateError::RolledBackToSuspended(
                "missing manifest_ref".to_owned(),
            ));
        };

        let t0 = Instant::now();
        if let Err(err) = self.driver.hydrate(&manifest, target_node) {
            self.driver.rollback_hydrate(target_node);
            if let Ok(rolled) = EvacuateHydrateFsm::step(
                &self.state,
                &EvacuateHydrateEvent::HydrateFailed { expected_epoch: ep },
            ) {
                self.state = rolled.state;
            }
            return Err(EvacuateHydrateError::RolledBackToSuspended(err));
        }

        let activated = EvacuateHydrateFsm::step(
            &self.state,
            &EvacuateHydrateEvent::HydrateSucceeded { expected_epoch: ep },
        )
        .map_err(|e| EvacuateHydrateError::RolledBackToSuspended(e.to_owned()))?;
        self.state = activated.state;

        Ok(HydrateReceipt {
            target_node,
            new_lease_epoch: self.state.lease_epoch,
            hydrate_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    }
}

/// Runtime driver for **Modal-class `L2 gVisor --nvproxy` GPU Sandboxes**: reuses verified
/// [`GpuCheckpointFsm`] (`cuda-checkpoint`), dumps VRAM into [`Tier1RamManager`] Pinned DMA slab,
/// and optionally streams into [`Tier2VolatileCacheStore`] for Tier-2/cross-node hydration.
pub struct L2GvisorGpuEvacuationDriver {
    sandbox_id: String,
    gpu_fsm: GpuCheckpointState,
    tier1_ram: Arc<Tier1RamManager>,
    volatile_cache: Option<Arc<Tier2VolatileCacheStore>>,
    vram_state: Vec<u8>,
    staged_pinned_slab: Option<PinnedSlabGuard>,
    fail_drain_once: bool,
}

impl L2GvisorGpuEvacuationDriver {
    /// Creates an `L2 gVisor` GPU evacuation driver backed by `tier1_ram` Pinned DMA slabs.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn new(
        sandbox_id: impl Into<String>,
        gpu_slots: u8,
        initial_vram_state: Vec<u8>,
        tier1_ram: Arc<Tier1RamManager>,
        volatile_cache: Option<Arc<Tier2VolatileCacheStore>>,
    ) -> Self {
        let gpu_fsm = GpuCheckpointState::new_running(gpu_slots.max(1), false)
            .unwrap_or_else(|_| GpuCheckpointState::new_running(1, false).expect("1 GPU slot"));
        Self {
            sandbox_id: sandbox_id.into(),
            gpu_fsm,
            tier1_ram,
            volatile_cache,
            vram_state: initial_vram_state,
            staged_pinned_slab: None,
            fail_drain_once: false,
        }
    }

    /// Current verified [`GpuCheckpointFsm`] state (verifies `held_gpu_slots == 0` when paused).
    #[must_use]
    pub const fn gpu_fsm_state(&self) -> GpuCheckpointState {
        self.gpu_fsm
    }

    /// Current resident GPU VRAM state bytes.
    #[must_use]
    pub fn vram_state(&self) -> &[u8] {
        &self.vram_state
    }

    /// Injects a one-shot drain failure to exercise fail-safe CUDA rollback in tests.
    pub fn inject_drain_failure_once(&mut self) {
        self.fail_drain_once = true;
    }
}

impl EvacuationDriver for L2GvisorGpuEvacuationDriver {
    fn quiesce(&mut self, _budget: Duration) -> Result<(), String> {
        let fenced = GpuCheckpointFsm::step(&self.gpu_fsm, &GpuCheckpointEvent::BeginPause)
            .map_err(|e| format!("gpu begin_pause rejected: {e:?}"))?;
        let locked = GpuCheckpointFsm::step(&fenced.state, &GpuCheckpointEvent::CudaLockSucceeded)
            .map_err(|e| format!("gpu cuda_lock failed: {e:?}"))?;
        self.gpu_fsm = locked.state;
        Ok(())
    }

    fn rollback_quiesce(&mut self) {
        let ev = match self.gpu_fsm.phase {
            GpuCheckpointPhase::Fenced => Some(GpuCheckpointEvent::CudaLockFailed),
            GpuCheckpointPhase::CudaLocked => Some(GpuCheckpointEvent::CudaCheckpointFailed),
            GpuCheckpointPhase::CudaCheckpointed | GpuCheckpointPhase::ContainerCheckpointed => {
                Some(GpuCheckpointEvent::ContainerCheckpointFailed)
            }
            _ => None,
        };
        if let Some(event) = ev
            && let Ok(out) = GpuCheckpointFsm::step(&self.gpu_fsm, &event)
        {
            self.gpu_fsm = out.state;
        }
        self.staged_pinned_slab = None;
    }

    fn drain_state(
        &mut self,
        target_tier: EvacuationTier,
        _remaining_budget: Duration,
        source_node: u32,
        lease_epoch: u64,
    ) -> Result<EvacuationManifestRef, String> {
        if self.fail_drain_once {
            self.fail_drain_once = false;
            return Err("injected cuda-checkpoint drain failure".to_owned());
        }

        // Dump VRAM directly into hard-capped Tier-1 Pinned DMA slab (zero pageable bounce,
        // skipping redundant CPU zero-fill on recycled warm slabs since we overwrite every byte).
        let mut slab = if self.vram_state.is_empty() {
            self.tier1_ram.alloc_pinned(1)
        } else {
            self.tier1_ram
                .alloc_pinned_for_overwrite(self.vram_state.len())
        }
        .map_err(|e| format!("tier1 pinned slab allocation failed: {e}"))?;
        slab[..self.vram_state.len()].copy_from_slice(&self.vram_state);

        let key = format!("gpu-vram/{}/ep-{lease_epoch}", self.sandbox_id);
        if matches!(
            target_tier,
            EvacuationTier::Tier2Nvme | EvacuationTier::Tier3Oss
        ) && let Some(vc) = &self.volatile_cache
        {
            vc.put(&key, &slab[..self.vram_state.len()], None, None)
                .map_err(|e| format!("tier2 volatile_cache dump failed: {e}"))?;
        }
        self.staged_pinned_slab = Some(slab);

        let ckpt =
            GpuCheckpointFsm::step(&self.gpu_fsm, &GpuCheckpointEvent::CudaCheckpointSucceeded)
                .and_then(|o| {
                    GpuCheckpointFsm::step(
                        &o.state,
                        &GpuCheckpointEvent::ContainerCheckpointSucceeded,
                    )
                })
                .map_err(|e| format!("gpu checkpoint commit failed: {e:?}"))?;
        self.gpu_fsm = ckpt.state;

        Ok(EvacuationManifestRef {
            manifest_id: format!("l2-gpu-{}-ep-{lease_epoch}", self.sandbox_id),
            tier: target_tier,
            state_bytes: self.vram_state.len() as u64,
            chunk_keys: vec![key],
            source_node,
            lease_epoch,
        })
    }

    fn release_compute(&mut self) -> Result<(), String> {
        let paused = GpuCheckpointFsm::step(&self.gpu_fsm, &GpuCheckpointEvent::GpuSlotsReleased)
            .map_err(|e| format!("gpu slot release failed: {e:?}"))?;
        if paused.state.held_gpu_slots != 0 {
            return Err("INV-S33 violation: held_gpu_slots != 0 after release".to_owned());
        }
        self.gpu_fsm = paused.state;
        // Free VRAM from active GPU memory now that it is staged in Tier-1 Pinned / Tier-2.
        self.vram_state.clear();
        Ok(())
    }

    fn hydrate(
        &mut self,
        manifest_ref: &EvacuationManifestRef,
        _target_node: u32,
    ) -> Result<(), String> {
        let mut st = GpuCheckpointFsm::step(
            &self.gpu_fsm,
            &GpuCheckpointEvent::BeginRestore {
                compat_ok: true,
                gpu_slots_available: true,
            },
        )
        .map_err(|e| format!("gpu begin_restore rejected: {e:?}"))?
        .state;
        st = GpuCheckpointFsm::step(&st, &GpuCheckpointEvent::RunscRestoreSucceeded)
            .map_err(|e| format!("gpu restore container failed: {e:?}"))?
            .state;

        // Hydrate VRAM bytes from Tier-1 Pinned DMA slab or Tier-2 VolatileCache.
        let restored = if let Some(slab) = self.staged_pinned_slab.take() {
            slab[..usize::try_from(manifest_ref.state_bytes).unwrap_or(0)].to_vec()
        } else if let Some(vc) = &self.volatile_cache
            && let Some(key) = manifest_ref.chunk_keys.first()
            && let Some(bytes) = vc.get(key).map_err(|e| e.to_string())?
        {
            bytes
        } else {
            return Err("no staged VRAM slab or Tier-2 blob available for hydrate".to_owned());
        };

        st = GpuCheckpointFsm::step(&st, &GpuCheckpointEvent::CudaRestoreSucceeded)
            .and_then(|o| {
                GpuCheckpointFsm::step(&o.state, &GpuCheckpointEvent::CudaUnlockSucceeded)
            })
            .map_err(|e| format!("gpu restore cuda failed: {e:?}"))?
            .state;

        self.vram_state = restored;
        self.gpu_fsm = st;
        Ok(())
    }

    fn rollback_hydrate(&mut self, _target_node: u32) {
        let ev = match self.gpu_fsm.phase {
            GpuCheckpointPhase::RestoringGpuAllocated => {
                Some(GpuCheckpointEvent::RunscRestoreFailed)
            }
            GpuCheckpointPhase::RestoringContainerUp => Some(GpuCheckpointEvent::CudaRestoreFailed),
            GpuCheckpointPhase::RestoringCudaRestored => Some(GpuCheckpointEvent::CudaUnlockFailed),
            _ => None,
        };
        if let Some(event) = ev
            && let Ok(out) = GpuCheckpointFsm::step(&self.gpu_fsm, &event)
        {
            self.gpu_fsm = out.state;
        }
    }
}

/// Runtime driver for **`L1 crun` Cooperative `/sleep?level=1|2` & `/wake_up`** workloads
/// (LLM inference scale-to-zero & colocated RL GPU flip without tearing down processes).
pub struct L1CrunCooperativeSleepDriver {
    workload_id: String,
    quiesce_http: String,
    resume_http: String,
    sleeping: bool,
}

impl L1CrunCooperativeSleepDriver {
    /// Creates a cooperative HTTP `/sleep` ↔ `/wake_up` driver.
    #[must_use]
    pub fn new(
        workload_id: impl Into<String>,
        quiesce_http: impl Into<String>,
        resume_http: impl Into<String>,
    ) -> Self {
        Self {
            workload_id: workload_id.into(),
            quiesce_http: quiesce_http.into(),
            resume_http: resume_http.into(),
            sleeping: false,
        }
    }

    /// Returns `true` when the workload has acknowledged `/sleep` and released compute/VRAM.
    #[must_use]
    pub const fn is_sleeping(&self) -> bool {
        self.sleeping
    }
}

impl EvacuationDriver for L1CrunCooperativeSleepDriver {
    fn quiesce(&mut self, budget: Duration) -> Result<(), String> {
        post_http_hook(&self.quiesce_http, budget)?;
        self.sleeping = true;
        Ok(())
    }

    fn rollback_quiesce(&mut self) {
        if self.sleeping {
            let _ = post_http_hook(&self.resume_http, Duration::from_secs(2));
            self.sleeping = false;
        }
    }

    fn drain_state(
        &mut self,
        target_tier: EvacuationTier,
        _remaining_budget: Duration,
        source_node: u32,
        lease_epoch: u64,
    ) -> Result<EvacuationManifestRef, String> {
        if !self.sleeping {
            return Err("cooperative workload did not enter sleep state".to_owned());
        }
        Ok(EvacuationManifestRef {
            manifest_id: format!("l1-sleep-{}-ep-{lease_epoch}", self.workload_id),
            tier: target_tier,
            state_bytes: 0,
            chunk_keys: Vec::new(),
            source_node,
            lease_epoch,
        })
    }

    fn release_compute(&mut self) -> Result<(), String> {
        if !self.sleeping {
            return Err("cannot release compute while L1 workload is awake".to_owned());
        }
        Ok(())
    }

    fn hydrate(
        &mut self,
        _manifest_ref: &EvacuationManifestRef,
        _target_node: u32,
    ) -> Result<(), String> {
        post_http_hook(&self.resume_http, Duration::from_secs(5))?;
        self.sleeping = false;
        Ok(())
    }

    fn rollback_hydrate(&mut self, _target_node: u32) {
        let _ = post_http_hook(&self.quiesce_http, Duration::from_secs(2));
        self.sleeping = true;
    }
}

/// Runtime driver for **`L3 Firecracker` Cross-Node Zero-Disk Live Migration / Fork**
/// streaming dirty memory pages + rootfs `CoW` delta directly over [`BulkMemoryClient`]
/// into a peer node's Tier-1/Tier-2 memory fabric.
pub struct L3FirecrackerBulkMemoryDriver {
    sandbox_id: String,
    peer_addr: SocketAddr,
    auth_token: Option<String>,
    dirty_pages: HashMap<String, Vec<u8>>,
    hydrated_pages: HashMap<String, Vec<u8>>,
    local_tier1_fallback: Option<Arc<Tier1HotMemoryMap>>,
}

impl L3FirecrackerBulkMemoryDriver {
    /// Creates an `L3 Firecracker` driver streaming dirty pages to `peer_addr` over `BulkMemory`.
    #[must_use]
    pub fn new(
        sandbox_id: impl Into<String>,
        peer_addr: SocketAddr,
        auth_token: Option<String>,
        dirty_pages: HashMap<String, Vec<u8>>,
    ) -> Self {
        Self {
            sandbox_id: sandbox_id.into(),
            peer_addr,
            auth_token,
            dirty_pages,
            hydrated_pages: HashMap::new(),
            local_tier1_fallback: None,
        }
    }

    /// Attaches an optional local Tier-1 hot memory fallback map.
    #[must_use]
    pub fn with_local_tier1_fallback(mut self, map: Arc<Tier1HotMemoryMap>) -> Self {
        self.local_tier1_fallback = Some(map);
        self
    }

    /// Returns pages materialized on the target node after `Hydrate`.
    #[must_use]
    pub const fn hydrated_pages(&self) -> &HashMap<String, Vec<u8>> {
        &self.hydrated_pages
    }
}

impl EvacuationDriver for L3FirecrackerBulkMemoryDriver {
    fn quiesce(&mut self, _budget: Duration) -> Result<(), String> {
        Ok(())
    }

    fn rollback_quiesce(&mut self) {}

    fn drain_state(
        &mut self,
        target_tier: EvacuationTier,
        _remaining_budget: Duration,
        source_node: u32,
        lease_epoch: u64,
    ) -> Result<EvacuationManifestRef, String> {
        let mut client = BulkMemoryClient::connect(
            self.peer_addr,
            self.auth_token.as_deref(),
            BulkTransportPreference::Auto,
            false,
        )
        .map_err(|e| format!("bulk memory connect to {} failed: {e}", self.peer_addr))?;

        let mut keys = Vec::with_capacity(self.dirty_pages.len());
        let mut items = Vec::with_capacity(self.dirty_pages.len());
        let mut total_bytes = 0_u64;
        for (page_key, data) in &self.dirty_pages {
            let full_key = format!("l3-mig/{}/ep-{lease_epoch}/{page_key}", self.sandbox_id);
            total_bytes = total_bytes.saturating_add(data.len() as u64);
            keys.push((full_key, data.as_slice()));
        }
        for (k, d) in &keys {
            items.push(BulkPutItem {
                key: k.as_str(),
                data: d,
                tag: None,
                pin_lease_ttl: None,
            });
        }
        let prefer_tier1 = target_tier == EvacuationTier::Tier1Ram;
        client
            .batch_put(&items, BulkPriorityClass::Interactive, prefer_tier1)
            .map_err(|e| format!("bulk memory batch_put failed: {e}"))?;

        let chunk_keys: Vec<String> = keys.into_iter().map(|(k, _)| k).collect();
        Ok(EvacuationManifestRef {
            manifest_id: format!("l3-fc-{}-ep-{lease_epoch}", self.sandbox_id),
            tier: target_tier,
            state_bytes: total_bytes,
            chunk_keys,
            source_node,
            lease_epoch,
        })
    }

    fn release_compute(&mut self) -> Result<(), String> {
        self.dirty_pages.clear();
        Ok(())
    }

    fn hydrate(
        &mut self,
        manifest_ref: &EvacuationManifestRef,
        _target_node: u32,
    ) -> Result<(), String> {
        let mut client = BulkMemoryClient::connect(
            self.peer_addr,
            self.auth_token.as_deref(),
            BulkTransportPreference::Auto,
            false,
        )
        .map_err(|e| format!("bulk memory hydrate connect failed: {e}"))?;
        let key_refs: Vec<&str> = manifest_ref.chunk_keys.iter().map(String::as_str).collect();
        let fetched = client
            .batch_get(&key_refs, BulkPriorityClass::Interactive)
            .map_err(|e| format!("bulk memory hydrate batch_get failed: {e}"))?;

        let mut restored = HashMap::with_capacity(manifest_ref.chunk_keys.len());
        for (key, maybe_bytes) in manifest_ref.chunk_keys.iter().zip(fetched) {
            let bytes = maybe_bytes
                .ok_or_else(|| format!("missing chunk {key} on BulkMemory peer during hydrate"))?;
            restored.insert(key.clone(), bytes);
        }
        self.hydrated_pages = restored;
        Ok(())
    }

    fn rollback_hydrate(&mut self, _target_node: u32) {
        self.hydrated_pages.clear();
    }
}

type BatchMaterializeFn = Box<dyn FnMut(Duration) -> Result<(String, u64), String> + Send>;

/// Runtime driver for **Batch / `mabox duck` Workers** performing step-boundary graceful
/// materialization and atomic `manifest_ref` commit within `drain_budget_ms` (e.g. Spot 30s).
pub struct GracefulBatchEvacuationDriver {
    job_id: String,
    step_commit: Arc<Mutex<Option<String>>>,
    on_materialize: BatchMaterializeFn,
}

impl GracefulBatchEvacuationDriver {
    /// Creates a batch/analytical worker driver executing `on_materialize` at a step boundary.
    #[must_use]
    pub fn new(
        job_id: impl Into<String>,
        on_materialize: impl FnMut(Duration) -> Result<(String, u64), String> + Send + 'static,
    ) -> Self {
        Self {
            job_id: job_id.into(),
            step_commit: Arc::new(Mutex::new(None)),
            on_materialize: Box::new(on_materialize),
        }
    }

    /// Last committed step-boundary manifest ID.
    #[must_use]
    pub fn last_committed_manifest(&self) -> Option<String> {
        self.step_commit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl EvacuationDriver for GracefulBatchEvacuationDriver {
    fn quiesce(&mut self, _budget: Duration) -> Result<(), String> {
        Ok(())
    }

    fn rollback_quiesce(&mut self) {}

    fn drain_state(
        &mut self,
        target_tier: EvacuationTier,
        remaining_budget: Duration,
        source_node: u32,
        lease_epoch: u64,
    ) -> Result<EvacuationManifestRef, String> {
        let (checkpoint_key, bytes) = (self.on_materialize)(remaining_budget)?;
        *self
            .step_commit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(checkpoint_key.clone());
        Ok(EvacuationManifestRef {
            manifest_id: format!("batch-{}-ep-{lease_epoch}", self.job_id),
            tier: target_tier,
            state_bytes: bytes,
            chunk_keys: vec![checkpoint_key],
            source_node,
            lease_epoch,
        })
    }

    fn release_compute(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn hydrate(
        &mut self,
        manifest_ref: &EvacuationManifestRef,
        _target_node: u32,
    ) -> Result<(), String> {
        if manifest_ref.chunk_keys.is_empty() {
            return Err("batch manifest missing committed checkpoint key".to_owned());
        }
        Ok(())
    }

    fn rollback_hydrate(&mut self, _target_node: u32) {}
}

fn post_http_hook(url: &str, timeout: Duration) -> Result<(), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("cooperative hook requires http:// URL, got {url}"))?;
    let (host_port, path) = rest
        .split_once('/')
        .map_or((rest, "/".to_owned()), |(h, p)| (h, format!("/{p}")));
    let addr = host_port
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host_port} failed: {e}"))?
        .next()
        .ok_or_else(|| format!("no socket addr for {host_port}"))?;

    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connect {host_port} failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write hook request failed: {e}"))?;
    let mut response_bytes = Vec::new();
    stream
        .read_to_end(&mut response_bytes)
        .map_err(|e| format!("read hook response failed: {e}"))?;
    let first_line = String::from_utf8_lossy(&response_bytes)
        .lines()
        .next()
        .unwrap_or("")
        .to_owned();
    let status_code = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if (200..300).contains(&status_code) {
        Ok(())
    } else {
        Err(format!(
            "hook {url} returned HTTP {status_code}: {first_line}"
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use mabox_protocol::EvacuationHook;
    use mabox_storage::VolatileCacheConfig;
    use mabox_ublk::Tier1RamConfig;

    use super::*;
    use crate::bulk_memory::{BulkMemoryServerConfig, start_bulk_memory_server};

    #[test]
    fn l2_gvisor_gpu_evacuate_to_tier1_pinned_zero_gpu_and_hydrate_with_rollback() {
        let dir = std::env::temp_dir().join(format!("mabox-evac-l2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let tier1 =
            Tier1RamManager::new(Tier1RamConfig::from_total_and_percent(16 * 1024 * 1024, 25));
        let vc = Tier2VolatileCacheStore::open(VolatileCacheConfig::new(&dir, 16 * 1024 * 1024))
            .expect("open vc");
        let tensor_bytes = vec![0x7E_u8; 256 * 1024];

        let driver = L2GvisorGpuEvacuationDriver::new(
            "sbx-gpu-1",
            1,
            tensor_bytes.clone(),
            Arc::clone(&tier1),
            Some(vc),
        );
        let mut coord =
            EvacuateHydrateCoordinator::new(1, 1, 4, EvacuationProfile::default(), driver)
                .expect("coord");

        // Guard: active Gang rank & RdmaPassthrough fail closed.
        coord.set_in_active_gang(true);
        assert!(matches!(
            coord.evacuate(EvacuationTier::Tier1Ram),
            Err(EvacuateHydrateError::Rejected(_))
        ));
        coord.set_in_active_gang(false);

        coord.set_rdma_passthrough(true);
        assert!(matches!(
            coord.evacuate(EvacuationTier::Tier1Ram),
            Err(EvacuateHydrateError::Rejected(_))
        ));
        coord.set_rdma_passthrough(false);

        // Drain failure cleanly rolls back CUDA & retains Active + 1 GPU slot.
        coord.driver_mut().inject_drain_failure_once();
        assert!(matches!(
            coord.evacuate(EvacuationTier::Tier1Ram),
            Err(EvacuateHydrateError::RolledBackToActive(_))
        ));
        assert_eq!(coord.state().phase, EvacuateHydratePhase::Active);
        assert_eq!(coord.state().held_gpu, 1);
        assert_eq!(
            coord.driver_mut().gpu_fsm_state().phase,
            GpuCheckpointPhase::Running
        );

        // Successful Evacuate to Tier-1 Pinned RAM -> Suspended with held_gpu == 0.
        let evac = coord.evacuate(EvacuationTier::Tier1Ram).expect("evacuate");
        assert_eq!(evac.manifest_ref.state_bytes, 256 * 1024);
        assert_eq!(coord.state().phase, EvacuateHydratePhase::Suspended);
        assert_eq!(coord.state().held_gpu, 0);
        assert_eq!(coord.state().held_cpu, 0);
        assert_eq!(coord.driver_mut().gpu_fsm_state().held_gpu_slots, 0);
        assert_eq!(tier1.stats().pinned_used_bytes, 256 * 1024);

        // Hydrate onto node 2 -> intact tensor state, lease_epoch 1 -> 2, pinned slab recycled.
        let hyd = coord.hydrate(2).expect("hydrate");
        assert_eq!(hyd.target_node, 2);
        assert_eq!(hyd.new_lease_epoch, 2);
        assert_eq!(coord.state().phase, EvacuateHydratePhase::Active);
        assert_eq!(coord.state().held_gpu, 1);
        assert_eq!(coord.driver_mut().vram_state(), tensor_bytes.as_slice());
        assert_eq!(tier1.stats().pinned_used_bytes, 0);
        assert_eq!(tier1.stats().warm_pool_bytes, 256 * 1024);
        assert_eq!(tier1.stats().warm_pool_slabs, 1);

        // Second Evacuate -> reuses parked warm pinned slab (zero cold mmap/mlock) and hydrates cleanly.
        let evac2 = coord
            .evacuate(EvacuationTier::Tier1Ram)
            .expect("second evacuate reuses warm slab");
        assert_eq!(evac2.manifest_ref.state_bytes, 256 * 1024);
        assert_eq!(tier1.stats().warm_pool_hits_total, 1);
        assert_eq!(tier1.stats().pinned_used_bytes, 256 * 1024);
        assert_eq!(tier1.stats().warm_pool_bytes, 0);
        let hyd2 = coord.hydrate(3).expect("second hydrate");
        assert_eq!(hyd2.target_node, 3);
        assert_eq!(hyd2.new_lease_epoch, 3);
        assert_eq!(coord.driver_mut().vram_state(), tensor_bytes.as_slice());

        // Empty-VRAM GPU sandbox uses the 1-byte zeroed pinned slab path cleanly.
        let empty_tier1 =
            Tier1RamManager::new(Tier1RamConfig::from_total_and_percent(1024 * 1024, 25));
        let empty_driver = L2GvisorGpuEvacuationDriver::new(
            "sbx-gpu-empty",
            1,
            Vec::new(),
            Arc::clone(&empty_tier1),
            None,
        );
        let mut empty_coord =
            EvacuateHydrateCoordinator::new(1, 1, 2, EvacuationProfile::default(), empty_driver)
                .expect("empty coord");
        let empty_evac = empty_coord
            .evacuate(EvacuationTier::Tier1Ram)
            .expect("empty evacuate");
        assert_eq!(empty_evac.manifest_ref.state_bytes, 0);
        assert_eq!(empty_tier1.stats().pinned_used_bytes, 1);
        empty_coord.hydrate(2).expect("empty hydrate");
        assert_eq!(empty_coord.driver_mut().vram_state(), b"");
        assert_eq!(empty_tier1.stats().pinned_used_bytes, 0);
        assert_eq!(empty_tier1.stats().warm_pool_bytes, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn l1_crun_cooperative_sleep_and_wake_up_http_hooks() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock inference server");
        let addr = listener.local_addr().expect("addr");
        let asleep = Arc::new(AtomicBool::new(false));
        let asleep_srv = Arc::clone(&asleep);

        let srv_handle = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0_u8; 512];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("POST /sleep?level=1 ") {
                    asleep_srv.store(true, Ordering::Release);
                } else if req.starts_with("POST /wake_up ") {
                    asleep_srv.store(false, Ordering::Release);
                }
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });

        let quiesce_url = format!("http://{addr}/sleep?level=1");
        let resume_url = format!("http://{addr}/wake_up");
        let profile = EvacuationProfile {
            drain_budget_ms: 5_000,
            supported_tiers: vec![EvacuationTier::Tier1Ram],
            cross_node_hydrate: false,
            preemption_priority: 10,
            hook: Some(EvacuationHook {
                quiesce_http: Some(quiesce_url.clone()),
                resume_http: Some(resume_url.clone()),
                graceful_signal: None,
            }),
        };
        let driver = L1CrunCooperativeSleepDriver::new("infer-worker-1", quiesce_url, resume_url);
        let mut coord =
            EvacuateHydrateCoordinator::new(1, 1, 8, profile, driver).expect("l1 coord");

        coord.evacuate(EvacuationTier::Tier1Ram).expect("l1 sleep");
        assert!(asleep.load(Ordering::Acquire));
        assert_eq!(coord.state().held_gpu, 0);

        // Cross-node hydrate MUST fail closed for in-place L1 /sleep (cross_node_hydrate == false).
        assert!(matches!(
            coord.hydrate(2),
            Err(EvacuateHydrateError::Rejected(_))
        ));

        // In-place hydrate on node 1 wakes up cleanly.
        let hyd = coord.hydrate(1).expect("l1 wake_up");
        assert_eq!(hyd.new_lease_epoch, 2);
        assert!(!asleep.load(Ordering::Acquire));
        assert_eq!(coord.state().held_gpu, 1);

        srv_handle.join().expect("mock server thread");
    }

    #[test]
    fn l3_firecracker_cross_node_zero_disk_bulk_memory_evacuate_and_hydrate() {
        let peer_mem = Tier1HotMemoryMap::new(16 * 1024 * 1024);
        let peer_srv = start_bulk_memory_server(BulkMemoryServerConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth_token: Some("mig-token".to_owned()),
            allow_insecure_no_auth: false,
            tier1_hot: Some(peer_mem),
            ..Default::default()
        })
        .expect("start bulk peer");

        let mut pages = HashMap::new();
        pages.insert("page-0".to_owned(), vec![0xAA_u8; 64 * 1024]);
        pages.insert("rootfs-cow-delta".to_owned(), vec![0xBB_u8; 32 * 1024]);

        let driver = L3FirecrackerBulkMemoryDriver::new(
            "fc-sbx-42",
            peer_srv.addr(),
            Some("mig-token".to_owned()),
            pages,
        );
        let mut coord =
            EvacuateHydrateCoordinator::new(1, 0, 2, EvacuationProfile::default(), driver)
                .expect("l3 coord");

        let evac = coord
            .evacuate(EvacuationTier::Tier1Ram)
            .expect("l3 bulk evacuate");
        assert_eq!(evac.manifest_ref.state_bytes, 96 * 1024);
        assert_eq!(coord.state().phase, EvacuateHydratePhase::Suspended);
        assert_eq!(coord.state().held_cpu, 0);

        let hyd = coord.hydrate(2).expect("l3 cross-node hydrate");
        assert_eq!(hyd.target_node, 2);
        assert_eq!(hyd.new_lease_epoch, 2);
        assert_eq!(coord.driver_mut().hydrated_pages().len(), 2);
    }

    #[test]
    fn batch_worker_graceful_spot_30s_evacuation_commits_manifest() {
        let profile = EvacuationProfile {
            drain_budget_ms: 25_000,
            supported_tiers: vec![EvacuationTier::Tier2Nvme, EvacuationTier::Tier3Oss],
            cross_node_hydrate: true,
            preemption_priority: -10,
            hook: None,
        };
        let driver = GracefulBatchEvacuationDriver::new("duck-job-7", |_budget| {
            Ok((
                "s3://bucket/checkpoints/duck-job-7/step-120.parquet".to_owned(),
                4096,
            ))
        });
        let mut coord =
            EvacuateHydrateCoordinator::new(1, 0, 4, profile, driver).expect("batch coord");

        // Tier1Ram not supported by this profile -> rejected fail-closed.
        assert!(matches!(
            coord.evacuate(EvacuationTier::Tier1Ram),
            Err(EvacuateHydrateError::Rejected(_))
        ));

        let evac = coord
            .evacuate(EvacuationTier::Tier3Oss)
            .expect("batch spot evacuate");
        assert_eq!(evac.manifest_ref.state_bytes, 4096);
        assert_eq!(
            coord.driver_mut().last_committed_manifest().as_deref(),
            Some("s3://bucket/checkpoints/duck-job-7/step-120.parquet")
        );
        let hyd = coord.hydrate(3).expect("batch hydrate on node 3");
        assert_eq!(hyd.target_node, 3);
        assert_eq!(hyd.new_lease_epoch, 2);
    }
}
