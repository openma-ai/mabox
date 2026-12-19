//! Pure Sans-I/O Fluid GPU Backfill Preemption, Fractional VRAM Budgeting,
//! Anti-Thrash Idle Hysteresis, and CUDA MPS Proportioning FSM
//! (Issue #273, `INV-S36`, `INV-L23`, `formal/ilvm/gpu_backfill_preemption.ilvm`).
//!
//! Coordinates three deterministic preemption triggers on a single GPU host:
//! 1. High-priority [`GpuSchedulingClass::Interactive`] arrival,
//! 2. Node-side NVML watermark self-sensing (`free_vram_mib` / `gpu_util_pct`),
//! 3. Explicit local gap-handshake signal (`gpu_idle` / `gpu_busy`).
//!
//! Guarantees proven exhaustively via ILVM (`16/16` mutants killed) and Rust
//! `bfs_verify`:
//! - Zero VRAM oversubscription (`interactive_vram_mib + backfill_vram_mib <= total_vram_mib`),
//! - Frozen backfill holds exactly `0 MiB` VRAM with a valid checkpoint,
//! - No double-restore (`Running` holds `backfill_target_vram_mib`, `Resuming` holds `0`),
//! - Monotonic `preempt_fence` prevents stale mid-resume completion from racing preemption,
//! - Anti-thrash idle hysteresis + busy/pressure gating blocks premature backfill start/resume.

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Scheduling priority class for GPU-backed sandboxes (Issue #273).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum GpuSchedulingClass {
    /// High-priority interactive / latency-sensitive inference workload (default).
    #[default]
    Interactive,
    /// Preemptible low-priority backfill workload frozen via `cuda-checkpoint`
    /// to `~0 MiB` VRAM whenever high-priority demand or host GPU pressure arrives.
    Backfill,
}

impl GpuSchedulingClass {
    /// Returns `true` when this scheduling class is the default [`Self::Interactive`].
    #[must_use]
    pub const fn is_interactive(&self) -> bool {
        matches!(self, Self::Interactive)
    }

    /// Returns `true` when this sandbox may be preemptively frozen to free VRAM.
    #[must_use]
    pub const fn is_backfill(&self) -> bool {
        matches!(self, Self::Backfill)
    }
}

/// Local gap-handshake signal written by an external GPU workload coordinator
/// (e.g. `MABOX_GPU_GAP_SIGNAL_FILE`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuGapSignal {
    /// Host GPU is idle and eligible for backfill once hysteresis completes.
    Idle,
    /// Host GPU is busy; active backfill must freeze immediately.
    Busy,
}

/// Parses a gap-handshake token (`"gpu_idle"` / `"idle"` vs `"gpu_busy"` / `"busy"`).
/// Unknown or empty values return `None` so callers can fail closed.
#[must_use]
pub fn parse_gpu_gap_signal(raw: &str) -> Option<GpuGapSignal> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "gpu_idle" | "idle" => Some(GpuGapSignal::Idle),
        "gpu_busy" | "busy" => Some(GpuGapSignal::Busy),
        _ => None,
    }
}

/// Point-in-time NVML GPU telemetry sample used for watermark self-sensing.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub struct NvmlWatermarkSample {
    /// Conservative minimum free VRAM across monitored GPUs in MiB.
    pub free_vram_mib: u32,
    /// Conservative total VRAM per GPU in MiB.
    pub total_vram_mib: u32,
    /// Conservative maximum SM utilization percentage (`0..=100`).
    pub gpu_util_pct: u8,
}

/// Policy parameters controlling NVML watermark preemption and anti-thrash
/// idle hysteresis before resuming frozen backfill workloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct GpuBackfillPolicy {
    /// Free VRAM floor in MiB below which NVML pressure triggers preemption.
    pub min_free_vram_mib: u32,
    /// GPU utilization ceiling (`0..=100`) above which NVML pressure triggers preemption.
    pub max_gpu_util_pct: u8,
    /// Consecutive clean idle samples required before backfill may start or resume (`>= 1`).
    pub resume_idle_samples: u8,
}

impl Default for GpuBackfillPolicy {
    fn default() -> Self {
        Self {
            min_free_vram_mib: 4_096,
            max_gpu_util_pct: 20,
            resume_idle_samples: 3,
        }
    }
}

/// Evaluates whether an [`NvmlWatermarkSample`] breaches the configured host
/// VRAM floor or GPU utilization ceiling.
#[must_use]
pub const fn evaluate_nvml_pressure(
    sample: NvmlWatermarkSample,
    policy: GpuBackfillPolicy,
) -> bool {
    sample.free_vram_mib < policy.min_free_vram_mib || sample.gpu_util_pct > policy.max_gpu_util_pct
}

/// Computes proportional `CUDA_MPS_ACTIVE_THREAD_PERCENTAGE` (`1..=100`) for a
/// fractional VRAM allocation on a GPU with `total_gpu_vram_mib`.
///
/// Returns `100` for whole-GPU allocations or when total VRAM is unknown (`0`).
#[must_use]
pub fn compute_mps_active_thread_percentage(
    requested_vram_mib: Option<u32>,
    total_gpu_vram_mib: u32,
) -> u8 {
    let Some(req) = requested_vram_mib else {
        return 100;
    };
    if total_gpu_vram_mib == 0 || req == 0 {
        return 100;
    }
    let scaled = u64::from(req).saturating_mul(100) / u64::from(total_gpu_vram_mib);
    u8::try_from(scaled.min(100)).unwrap_or(100).max(1)
}

/// Resolves the effective `CUDA_MPS_ACTIVE_THREAD_PERCENTAGE` (`1..=100`) for
/// an MPS client (`INV-S38`).
///
/// - When `explicit_thread_pct` is `None` (multi-tenant safe default), derives
///   the proportional SM share from `requested_vram_mib / total_gpu_vram_mib`.
/// - When `explicit_thread_pct` is `Some(pct)`, honors the explicit ceiling
///   clamped into `1..=100` (e.g. `Some(100)` for elastic SM bursting in
///   staggered single-tenant inference + training co-location on one GPU).
#[must_use]
pub fn resolve_mps_active_thread_percentage(
    requested_vram_mib: Option<u32>,
    total_gpu_vram_mib: u32,
    explicit_thread_pct: Option<u8>,
) -> u8 {
    match explicit_thread_pct {
        Some(pct) => pct.clamp(1, 100),
        None => compute_mps_active_thread_percentage(requested_vram_mib, total_gpu_vram_mib),
    }
}

/// Formats NVIDIA MPS `CUDA_MPS_PINNED_DEVICE_MEM_LIMIT` (`"0=<MiB>M,1=<MiB>M,..."`)
/// for a fractional GPU allocation (`INV-S38`).
///
/// Returns `None` for whole-GPU allocations (`requested_vram_mib == None` or
/// `Some(0)`) or when `allocated_gpu_count == 0`, so exclusive whole-GPU owners
/// retain unrestricted physical VRAM while every fractional MPS client receives
/// a hardware-enforced per-device VRAM cap that prevents OOM spillover onto
/// co-located peers even under 100% elastic SM burst.
#[must_use]
pub fn format_mps_pinned_device_mem_limit(
    allocated_gpu_count: usize,
    requested_vram_mib: Option<u32>,
) -> Option<String> {
    let vram_mib = requested_vram_mib.filter(|&v| v > 0)?;
    if allocated_gpu_count == 0 {
        return None;
    }
    let mut parts = Vec::with_capacity(allocated_gpu_count);
    for ordinal in 0..allocated_gpu_count {
        parts.push(format!("{ordinal}={vram_mib}M"));
    }
    Some(parts.join(","))
}

/// Resolved per-client NVIDIA CUDA MPS resource limits injected into the OCI
/// container environment (`INV-S38`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GpuMpsClientLimits {
    /// Effective `CUDA_MPS_ACTIVE_THREAD_PERCENTAGE` (`1..=100`).
    pub active_thread_percentage: u8,
    /// Optional `CUDA_MPS_PINNED_DEVICE_MEM_LIMIT` (e.g. `"0=40960M"`), set
    /// automatically for every fractional VRAM MPS client.
    pub pinned_device_mem_limit: Option<String>,
}

/// Single-source-of-truth Sans-I/O resolver for NVIDIA MPS client environment
/// limits shared across L1 `crun` and L2 `gVisor` runtimes (`INV-S38`).
#[must_use]
pub fn resolve_gpu_mps_client_limits(
    allocated_gpu_count: usize,
    requested_vram_mib: Option<u32>,
    total_gpu_vram_mib: u32,
    explicit_thread_pct: Option<u8>,
) -> GpuMpsClientLimits {
    GpuMpsClientLimits {
        active_thread_percentage: resolve_mps_active_thread_percentage(
            requested_vram_mib,
            total_gpu_vram_mib,
            explicit_thread_pct,
        ),
        pinned_device_mem_limit: format_mps_pinned_device_mem_limit(
            allocated_gpu_count,
            requested_vram_mib,
        ),
    }
}

/// Computes the VRAM footprint (in MiB) consumed by a GPU sandbox on a node
/// whose per-GPU VRAM capacity is `node_per_gpu_vram_mib`.
#[must_use]
pub const fn effective_sandbox_gpu_vram_mib(
    gpu_count: u8,
    requested_vram_mib: Option<u32>,
    node_per_gpu_vram_mib: u32,
) -> u64 {
    if gpu_count == 0 {
        return 0;
    }
    let per_gpu = match requested_vram_mib {
        Some(vram) => vram as u64,
        None => node_per_gpu_vram_mib as u64,
    };
    per_gpu.saturating_mul(gpu_count as u64)
}

/// Fail-closed check evaluating whether a node with `(capacity_gpus,
/// per_gpu_vram_mib, allocated_gpus, allocated_vram_mib)` has sufficient GPU
/// slot and VRAM budget headroom for `(req_gpus, req_vram_mib)`.
///
/// Preserves 100% backward compatibility for whole-GPU reservations
/// (`req_vram_mib == None`) including legacy nodes with `per_gpu_vram_mib == 0`,
/// while enabling multi-sandbox fractional VRAM co-location on nodes that report
/// per-GPU VRAM capacity.
#[must_use]
pub const fn evaluate_gpu_vram_budget(
    capacity_gpus: u32,
    per_gpu_vram_mib: u32,
    allocated_gpus: u32,
    allocated_vram_mib: u64,
    req_gpus: u32,
    req_vram_mib: Option<u32>,
) -> bool {
    if req_gpus == 0 {
        return true;
    }
    if capacity_gpus < req_gpus {
        return false;
    }
    if let Some(req_per_gpu) = req_vram_mib {
        if req_per_gpu == 0 || req_per_gpu > per_gpu_vram_mib {
            return false;
        }
        let total_vram = (capacity_gpus as u64).saturating_mul(per_gpu_vram_mib as u64);
        let needed = (req_per_gpu as u64).saturating_mul(req_gpus as u64);
        total_vram.saturating_sub(allocated_vram_mib) >= needed
    } else {
        if per_gpu_vram_mib == 0 {
            return capacity_gpus.saturating_sub(allocated_gpus) >= req_gpus;
        }
        let total_vram = (capacity_gpus as u64).saturating_mul(per_gpu_vram_mib as u64);
        let needed = (per_gpu_vram_mib as u64).saturating_mul(req_gpus as u64);
        let available_vram = total_vram.saturating_sub(allocated_vram_mib);
        available_vram >= needed && capacity_gpus.saturating_sub(allocated_gpus) >= req_gpus
    }
}

/// High-priority interactive workload phase on a managed GPU.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InteractiveGpuPhase {
    Idle,
    WaitingPreempt,
    Running,
}

/// Preemptible backfill workload phase on a managed GPU.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackfillGpuPhase {
    Idle,
    Running,
    Freezing,
    Frozen,
    Resuming,
}

/// Deterministic side effects emitted by [`GpuBackfillFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum GpuBackfillEffect {
    FreezeBackfillCuda { fence: u64 },
    ResumeBackfillCuda { fence: u64 },
    AdmitInteractive { vram_mib: u32 },
    RejectStaleResume { fence: u64 },
}

/// Pure Sans-I/O state for [`GpuBackfillFsm`] (`INV-S36` / `INV-L23`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct GpuBackfillState {
    pub total_vram_mib: u32,
    pub backfill_target_vram_mib: u32,
    pub interactive: InteractiveGpuPhase,
    pub backfill: BackfillGpuPhase,
    pub interactive_vram_mib: u32,
    pub interactive_waiting_vram_mib: u32,
    pub backfill_vram_mib: u32,
    pub checkpoint_ready: bool,
    pub gap_busy: bool,
    pub nvml_pressure: bool,
    pub idle_hysteresis_samples: u8,
    pub required_idle_samples: u8,
    pub preempt_fence: u64,
    pub resume_fence: u64,
}

impl GpuBackfillState {
    /// Initializes an idle GPU backfill coordinator with `total_vram_mib`,
    /// `backfill_target_vram_mib`, and anti-thrash hysteresis threshold
    /// `required_idle_samples` (clamped to `>= 1`).
    ///
    /// # Errors
    ///
    /// Returns an error if `total_vram_mib == 0`, `backfill_target_vram_mib == 0`,
    /// or `backfill_target_vram_mib > total_vram_mib`.
    pub fn new(
        total_vram_mib: u32,
        backfill_target_vram_mib: u32,
        required_idle_samples: u8,
    ) -> Result<Self, &'static str> {
        if total_vram_mib == 0
            || backfill_target_vram_mib == 0
            || backfill_target_vram_mib > total_vram_mib
        {
            return Err("invalid GPU backfill VRAM configuration");
        }
        Ok(Self {
            total_vram_mib,
            backfill_target_vram_mib,
            interactive: InteractiveGpuPhase::Idle,
            backfill: BackfillGpuPhase::Idle,
            interactive_vram_mib: 0,
            interactive_waiting_vram_mib: 0,
            backfill_vram_mib: 0,
            checkpoint_ready: false,
            gap_busy: false,
            nvml_pressure: false,
            idle_hysteresis_samples: 0,
            required_idle_samples: required_idle_samples.max(1),
            preempt_fence: 1,
            resume_fence: 0,
        })
    }

    /// Returns `true` when all anti-thrash hysteresis and busy/pressure gates
    /// allow starting or resuming backfill on this GPU.
    #[must_use]
    pub const fn backfill_eligible(&self) -> bool {
        matches!(self.interactive, InteractiveGpuPhase::Idle)
            && !self.gap_busy
            && !self.nvml_pressure
            && self.idle_hysteresis_samples >= self.required_idle_samples
    }
}

/// Deterministic input events driving [`GpuBackfillFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum GpuBackfillEvent {
    GapSignal(GpuGapSignal),
    NvmlPressure(bool),
    IdleTick,
    InteractiveArrive { vram_mib: u32 },
    InteractiveRelease,
    BackfillStart,
    BackfillFreezeSucceeded,
    BackfillFreezeFailed,
    BackfillBeginResume,
    BackfillResumeSucceeded { fence: u64 },
    BackfillResumeFailed,
}

/// Pure Sans-I/O GPU backfill preemption state machine (`INV-S36`, `INV-L23`).
pub struct GpuBackfillFsm;

impl PureStateMachine for GpuBackfillFsm {
    type State = GpuBackfillState;
    type Event = GpuBackfillEvent;
    type Effect = GpuBackfillEffect;
    type Error = &'static str;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        match *event {
            GpuBackfillEvent::GapSignal(GpuGapSignal::Busy) => {
                if next.gap_busy {
                    return Ok(StepOutcome {
                        state: next,
                        effects: Vec::new(),
                    });
                }
                next.gap_busy = true;
                next.idle_hysteresis_samples = 0;
                next.preempt_fence = next.preempt_fence.saturating_add(1);
                let mut effects = Vec::new();
                if next.backfill == BackfillGpuPhase::Running {
                    next.backfill = BackfillGpuPhase::Freezing;
                    effects.push(GpuBackfillEffect::FreezeBackfillCuda {
                        fence: next.preempt_fence,
                    });
                }
                Ok(StepOutcome {
                    state: next,
                    effects,
                })
            }
            GpuBackfillEvent::GapSignal(GpuGapSignal::Idle) => {
                next.gap_busy = false;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            GpuBackfillEvent::NvmlPressure(true) => {
                if next.nvml_pressure {
                    return Ok(StepOutcome {
                        state: next,
                        effects: Vec::new(),
                    });
                }
                next.nvml_pressure = true;
                next.idle_hysteresis_samples = 0;
                next.preempt_fence = next.preempt_fence.saturating_add(1);
                let mut effects = Vec::new();
                if next.backfill == BackfillGpuPhase::Running {
                    next.backfill = BackfillGpuPhase::Freezing;
                    effects.push(GpuBackfillEffect::FreezeBackfillCuda {
                        fence: next.preempt_fence,
                    });
                }
                Ok(StepOutcome {
                    state: next,
                    effects,
                })
            }
            GpuBackfillEvent::NvmlPressure(false) => {
                next.nvml_pressure = false;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            GpuBackfillEvent::IdleTick => {
                if matches!(next.interactive, InteractiveGpuPhase::Idle)
                    && !next.gap_busy
                    && !next.nvml_pressure
                {
                    if next.idle_hysteresis_samples < next.required_idle_samples {
                        next.idle_hysteresis_samples =
                            next.idle_hysteresis_samples.saturating_add(1);
                    }
                } else {
                    next.idle_hysteresis_samples = 0;
                }
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            GpuBackfillEvent::InteractiveArrive { vram_mib } => {
                if next.interactive != InteractiveGpuPhase::Idle {
                    return Err("interactive workload already active or waiting");
                }
                if vram_mib == 0 || vram_mib > next.total_vram_mib {
                    return Err("interactive VRAM request exceeds GPU capacity");
                }
                next.idle_hysteresis_samples = 0;
                next.preempt_fence = next.preempt_fence.saturating_add(1);
                let fits_now = u64::from(vram_mib)
                    .saturating_add(u64::from(next.backfill_vram_mib))
                    <= u64::from(next.total_vram_mib)
                    && next.backfill != BackfillGpuPhase::Resuming;
                if fits_now {
                    next.interactive = InteractiveGpuPhase::Running;
                    next.interactive_vram_mib = vram_mib;
                    return Ok(StepOutcome {
                        state: next,
                        effects: vec![GpuBackfillEffect::AdmitInteractive { vram_mib }],
                    });
                }
                next.interactive = InteractiveGpuPhase::WaitingPreempt;
                next.interactive_waiting_vram_mib = vram_mib;
                let mut effects = Vec::new();
                if next.backfill == BackfillGpuPhase::Running {
                    next.backfill = BackfillGpuPhase::Freezing;
                    effects.push(GpuBackfillEffect::FreezeBackfillCuda {
                        fence: next.preempt_fence,
                    });
                }
                Ok(StepOutcome {
                    state: next,
                    effects,
                })
            }
            GpuBackfillEvent::InteractiveRelease => {
                if next.interactive != InteractiveGpuPhase::Running {
                    return Err("cannot release non-running interactive workload");
                }
                next.interactive = InteractiveGpuPhase::Idle;
                next.interactive_vram_mib = 0;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            GpuBackfillEvent::BackfillStart => {
                if next.backfill != BackfillGpuPhase::Idle {
                    return Err("backfill already initialized");
                }
                if !next.backfill_eligible() {
                    return Err(
                        "backfill blocked by busy signal, NVML pressure, or idle hysteresis",
                    );
                }
                next.backfill = BackfillGpuPhase::Running;
                next.backfill_vram_mib = next.backfill_target_vram_mib;
                next.checkpoint_ready = false;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            GpuBackfillEvent::BackfillFreezeSucceeded => {
                if next.backfill != BackfillGpuPhase::Freezing {
                    return Err("backfill is not freezing");
                }
                next.backfill = BackfillGpuPhase::Frozen;
                next.backfill_vram_mib = 0;
                next.checkpoint_ready = true;
                let mut effects = Vec::new();
                if next.interactive == InteractiveGpuPhase::WaitingPreempt {
                    let vram_mib = next.interactive_waiting_vram_mib;
                    next.interactive = InteractiveGpuPhase::Running;
                    next.interactive_vram_mib = vram_mib;
                    next.interactive_waiting_vram_mib = 0;
                    effects.push(GpuBackfillEffect::AdmitInteractive { vram_mib });
                }
                Ok(StepOutcome {
                    state: next,
                    effects,
                })
            }
            GpuBackfillEvent::BackfillFreezeFailed => {
                if next.backfill != BackfillGpuPhase::Freezing {
                    return Err("backfill is not freezing");
                }
                let fence = next.preempt_fence;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![GpuBackfillEffect::FreezeBackfillCuda { fence }],
                })
            }
            GpuBackfillEvent::BackfillBeginResume => {
                if next.backfill != BackfillGpuPhase::Frozen || !next.checkpoint_ready {
                    return Err("backfill is not frozen with a valid checkpoint");
                }
                if !next.backfill_eligible() {
                    return Err(
                        "backfill resume blocked by busy signal, NVML pressure, or idle hysteresis",
                    );
                }
                next.backfill = BackfillGpuPhase::Resuming;
                next.resume_fence = next.preempt_fence;
                let fence = next.resume_fence;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![GpuBackfillEffect::ResumeBackfillCuda { fence }],
                })
            }
            GpuBackfillEvent::BackfillResumeSucceeded { fence } => {
                if next.backfill != BackfillGpuPhase::Resuming {
                    return Err("backfill is not resuming");
                }
                if fence != next.preempt_fence
                    || fence != next.resume_fence
                    || next.interactive != InteractiveGpuPhase::Idle
                    || next.gap_busy
                    || next.nvml_pressure
                {
                    next.backfill = BackfillGpuPhase::Frozen;
                    next.backfill_vram_mib = 0;
                    if next.interactive == InteractiveGpuPhase::WaitingPreempt {
                        let vram_mib = next.interactive_waiting_vram_mib;
                        next.interactive = InteractiveGpuPhase::Running;
                        next.interactive_vram_mib = vram_mib;
                        next.interactive_waiting_vram_mib = 0;
                        return Ok(StepOutcome {
                            state: next,
                            effects: vec![GpuBackfillEffect::AdmitInteractive { vram_mib }],
                        });
                    }
                    return Ok(StepOutcome {
                        state: next,
                        effects: vec![GpuBackfillEffect::RejectStaleResume { fence }],
                    });
                }
                next.backfill = BackfillGpuPhase::Running;
                next.backfill_vram_mib = next.backfill_target_vram_mib;
                next.checkpoint_ready = false;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            GpuBackfillEvent::BackfillResumeFailed => {
                if next.backfill != BackfillGpuPhase::Resuming {
                    return Err("backfill is not resuming");
                }
                next.backfill = BackfillGpuPhase::Frozen;
                next.backfill_vram_mib = 0;
                let mut effects = Vec::new();
                if next.interactive == InteractiveGpuPhase::WaitingPreempt {
                    let vram_mib = next.interactive_waiting_vram_mib;
                    next.interactive = InteractiveGpuPhase::Running;
                    next.interactive_vram_mib = vram_mib;
                    next.interactive_waiting_vram_mib = 0;
                    effects.push(GpuBackfillEffect::AdmitInteractive { vram_mib });
                }
                Ok(StepOutcome {
                    state: next,
                    effects,
                })
            }
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        let total_used = u64::from(state.interactive_vram_mib)
            .saturating_add(u64::from(state.backfill_vram_mib));
        if total_used > u64::from(state.total_vram_mib) {
            return Err("INV-S36: VRAM oversubscribed");
        }
        match state.backfill {
            BackfillGpuPhase::Idle => {
                if state.backfill_vram_mib != 0 {
                    return Err("INV-S36: Idle backfill holds non-zero VRAM");
                }
            }
            BackfillGpuPhase::Frozen => {
                if state.backfill_vram_mib != 0 || !state.checkpoint_ready {
                    return Err("INV-S36: Frozen backfill must hold 0 VRAM with checkpoint");
                }
            }
            BackfillGpuPhase::Running => {
                if state.backfill_vram_mib != state.backfill_target_vram_mib
                    || state.checkpoint_ready
                {
                    return Err("INV-S36: Running backfill VRAM/checkpoint mismatch");
                }
            }
            BackfillGpuPhase::Freezing => {
                if state.backfill_vram_mib != state.backfill_target_vram_mib {
                    return Err("INV-S36: Freezing backfill must retain VRAM until frozen");
                }
            }
            BackfillGpuPhase::Resuming => {
                if state.backfill_vram_mib != 0 || !state.checkpoint_ready {
                    return Err("INV-S36: Resuming backfill must hold 0 VRAM until committed");
                }
            }
        }
        match state.interactive {
            InteractiveGpuPhase::Idle => {
                if state.interactive_vram_mib != 0 || state.interactive_waiting_vram_mib != 0 {
                    return Err("INV-S36: Idle interactive holds non-zero VRAM");
                }
            }
            InteractiveGpuPhase::WaitingPreempt => {
                if state.interactive_vram_mib != 0 || state.interactive_waiting_vram_mib == 0 {
                    return Err("INV-S36: WaitingPreempt interactive VRAM mismatch");
                }
            }
            InteractiveGpuPhase::Running => {
                if state.interactive_vram_mib == 0 {
                    return Err("INV-S36: Running interactive holds 0 VRAM");
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn gpu_backfill_fsm_exhaustive_bfs_and_anti_vacuity() {
        let init = GpuBackfillState::new(80_000, 40_000, 2).expect("valid init");
        assert_eq!(
            GpuBackfillState::new(80_000, 40_000, 0)
                .expect("clamp idle samples")
                .required_idle_samples,
            1
        );
        assert!(GpuBackfillState::new(0, 40_000, 2).is_err());
        assert!(GpuBackfillState::new(80_000, 0, 2).is_err());
        assert!(GpuBackfillState::new(40_000, 80_000, 2).is_err());

        let report = bfs_verify::<GpuBackfillFsm, _>(
            init,
            |s| {
                let mut evs = vec![
                    GpuBackfillEvent::IdleTick,
                    GpuBackfillEvent::GapSignal(GpuGapSignal::Idle),
                    GpuBackfillEvent::NvmlPressure(false),
                    GpuBackfillEvent::InteractiveRelease,
                    GpuBackfillEvent::BackfillStart,
                    GpuBackfillEvent::BackfillFreezeSucceeded,
                    GpuBackfillEvent::BackfillFreezeFailed,
                    GpuBackfillEvent::BackfillBeginResume,
                    GpuBackfillEvent::BackfillResumeSucceeded {
                        fence: s.resume_fence,
                    },
                    GpuBackfillEvent::BackfillResumeSucceeded {
                        fence: s.preempt_fence,
                    },
                    GpuBackfillEvent::BackfillResumeFailed,
                ];
                if s.preempt_fence < 4 {
                    evs.push(GpuBackfillEvent::GapSignal(GpuGapSignal::Busy));
                    evs.push(GpuBackfillEvent::NvmlPressure(true));
                    evs.push(GpuBackfillEvent::InteractiveArrive { vram_mib: 80_000 });
                    evs.push(GpuBackfillEvent::InteractiveArrive { vram_mib: 40_000 });
                }
                evs
            },
            4_000,
        )
        .expect("BFS verify must hold all INV-S36 invariants");
        assert!(report.states_explored > 50);

        // Negative anti-vacuity checks across every invariant branch.
        let mut corrupt = GpuBackfillState::new(80_000, 40_000, 2).expect("init");
        corrupt.interactive = InteractiveGpuPhase::Running;
        corrupt.interactive_vram_mib = 50_000;
        corrupt.backfill = BackfillGpuPhase::Running;
        corrupt.backfill_vram_mib = 40_000;
        assert!(GpuBackfillFsm::check_invariants(&corrupt).is_err());

        let mut idle_leak = GpuBackfillState::new(80_000, 40_000, 2).expect("init");
        idle_leak.backfill_vram_mib = 1;
        assert!(GpuBackfillFsm::check_invariants(&idle_leak).is_err());

        let mut frozen_leak = GpuBackfillState::new(80_000, 40_000, 2).expect("init");
        frozen_leak.backfill = BackfillGpuPhase::Frozen;
        frozen_leak.backfill_vram_mib = 1024;
        frozen_leak.checkpoint_ready = true;
        assert!(GpuBackfillFsm::check_invariants(&frozen_leak).is_err());

        let mut frozen_no_cp = GpuBackfillState::new(80_000, 40_000, 2).expect("init");
        frozen_no_cp.backfill = BackfillGpuPhase::Frozen;
        frozen_no_cp.checkpoint_ready = false;
        assert!(GpuBackfillFsm::check_invariants(&frozen_no_cp).is_err());

        let mut run_bad = GpuBackfillState::new(80_000, 40_000, 2).expect("init");
        run_bad.backfill = BackfillGpuPhase::Running;
        run_bad.backfill_vram_mib = 0;
        assert!(GpuBackfillFsm::check_invariants(&run_bad).is_err());

        let mut freezing_bad = GpuBackfillState::new(80_000, 40_000, 2).expect("init");
        freezing_bad.backfill = BackfillGpuPhase::Freezing;
        freezing_bad.backfill_vram_mib = 0;
        assert!(GpuBackfillFsm::check_invariants(&freezing_bad).is_err());

        let mut resuming_bad = GpuBackfillState::new(80_000, 40_000, 2).expect("init");
        resuming_bad.backfill = BackfillGpuPhase::Resuming;
        resuming_bad.backfill_vram_mib = 10;
        resuming_bad.checkpoint_ready = true;
        assert!(GpuBackfillFsm::check_invariants(&resuming_bad).is_err());

        let mut inter_idle_bad = GpuBackfillState::new(80_000, 40_000, 2).expect("init");
        inter_idle_bad.interactive_vram_mib = 10;
        assert!(GpuBackfillFsm::check_invariants(&inter_idle_bad).is_err());

        let mut inter_wait_bad = GpuBackfillState::new(80_000, 40_000, 2).expect("init");
        inter_wait_bad.interactive = InteractiveGpuPhase::WaitingPreempt;
        inter_wait_bad.interactive_waiting_vram_mib = 0;
        assert!(GpuBackfillFsm::check_invariants(&inter_wait_bad).is_err());

        let mut inter_run_bad = GpuBackfillState::new(80_000, 40_000, 2).expect("init");
        inter_run_bad.interactive = InteractiveGpuPhase::Running;
        inter_run_bad.interactive_vram_mib = 0;
        assert!(GpuBackfillFsm::check_invariants(&inter_run_bad).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn gpu_backfill_preemption_fence_hysteresis_and_vram_budget_helpers() {
        assert!(GpuSchedulingClass::Interactive.is_interactive());
        assert!(!GpuSchedulingClass::Interactive.is_backfill());
        assert!(GpuSchedulingClass::Backfill.is_backfill());
        assert!(!GpuSchedulingClass::Backfill.is_interactive());

        assert_eq!(parse_gpu_gap_signal("gpu_idle\n"), Some(GpuGapSignal::Idle));
        assert_eq!(parse_gpu_gap_signal("IDLE"), Some(GpuGapSignal::Idle));
        assert_eq!(parse_gpu_gap_signal("gpu_busy"), Some(GpuGapSignal::Busy));
        assert_eq!(parse_gpu_gap_signal("busy "), Some(GpuGapSignal::Busy));
        assert_eq!(parse_gpu_gap_signal(""), None);
        assert_eq!(parse_gpu_gap_signal("unknown"), None);

        let policy = GpuBackfillPolicy::default();
        assert!(!evaluate_nvml_pressure(
            NvmlWatermarkSample {
                free_vram_mib: 4_096,
                total_vram_mib: 81_920,
                gpu_util_pct: 20,
            },
            policy
        ));
        assert!(evaluate_nvml_pressure(
            NvmlWatermarkSample {
                free_vram_mib: 4_095,
                total_vram_mib: 81_920,
                gpu_util_pct: 5,
            },
            policy
        ));
        assert!(evaluate_nvml_pressure(
            NvmlWatermarkSample {
                free_vram_mib: 40_000,
                total_vram_mib: 81_920,
                gpu_util_pct: 21,
            },
            policy
        ));

        // Proportional MPS thread percentage.
        assert_eq!(compute_mps_active_thread_percentage(None, 80_000), 100);
        assert_eq!(compute_mps_active_thread_percentage(Some(20_000), 0), 100);
        assert_eq!(compute_mps_active_thread_percentage(Some(0), 80_000), 100);
        assert_eq!(
            compute_mps_active_thread_percentage(Some(80_000), 80_000),
            100
        );
        assert_eq!(
            compute_mps_active_thread_percentage(Some(20_000), 80_000),
            25
        );
        assert_eq!(compute_mps_active_thread_percentage(Some(100), 80_000), 1);

        // Elastic SM burst + hard pinned VRAM limit resolution (INV-S38).
        assert_eq!(
            resolve_mps_active_thread_percentage(Some(40_960), 81_920, None),
            50
        );
        assert_eq!(
            resolve_mps_active_thread_percentage(Some(40_960), 81_920, Some(100)),
            100
        );
        assert_eq!(
            resolve_mps_active_thread_percentage(Some(40_960), 81_920, Some(75)),
            75
        );
        assert_eq!(
            resolve_mps_active_thread_percentage(Some(40_960), 81_920, Some(0)),
            1
        );
        assert_eq!(
            resolve_mps_active_thread_percentage(Some(40_960), 81_920, Some(200)),
            100
        );
        assert_eq!(format_mps_pinned_device_mem_limit(0, Some(40_960)), None);
        assert_eq!(format_mps_pinned_device_mem_limit(1, None), None);
        assert_eq!(format_mps_pinned_device_mem_limit(1, Some(0)), None);
        assert_eq!(
            format_mps_pinned_device_mem_limit(1, Some(36_864)).as_deref(),
            Some("0=36864M")
        );
        assert_eq!(
            format_mps_pinned_device_mem_limit(2, Some(24_576)).as_deref(),
            Some("0=24576M,1=24576M")
        );
        let burst_limits = resolve_gpu_mps_client_limits(1, Some(36_864), 81_920, Some(100));
        assert_eq!(
            burst_limits,
            GpuMpsClientLimits {
                active_thread_percentage: 100,
                pinned_device_mem_limit: Some("0=36864M".to_owned()),
            }
        );
        let proportional_limits = resolve_gpu_mps_client_limits(1, Some(20_000), 80_000, None);
        assert_eq!(
            proportional_limits,
            GpuMpsClientLimits {
                active_thread_percentage: 25,
                pinned_device_mem_limit: Some("0=20000M".to_owned()),
            }
        );
        let whole_gpu_limits = resolve_gpu_mps_client_limits(1, None, 81_920, None);
        assert_eq!(
            whole_gpu_limits,
            GpuMpsClientLimits {
                active_thread_percentage: 100,
                pinned_device_mem_limit: None,
            }
        );

        // Effective VRAM and fractional vs whole-GPU budget math.
        assert_eq!(effective_sandbox_gpu_vram_mib(0, Some(16_384), 81_920), 0);
        assert_eq!(
            effective_sandbox_gpu_vram_mib(1, Some(24_576), 81_920),
            24_576
        );
        assert_eq!(effective_sandbox_gpu_vram_mib(2, None, 81_920), 163_840);

        assert!(evaluate_gpu_vram_budget(0, 0, 0, 0, 0, None));
        assert!(!evaluate_gpu_vram_budget(1, 81_920, 0, 0, 2, Some(20_000)));
        assert!(!evaluate_gpu_vram_budget(1, 81_920, 0, 0, 1, Some(0)));
        assert!(!evaluate_gpu_vram_budget(1, 0, 0, 0, 1, Some(16_384)));
        assert!(!evaluate_gpu_vram_budget(1, 81_920, 0, 0, 1, Some(81_921)));
        // Exact boundary checks (kills `>=` vs `>` and `<=` vs `<`).
        assert!(evaluate_gpu_vram_budget(1, 81_920, 0, 0, 1, Some(81_920)));
        assert!(evaluate_gpu_vram_budget(
            1,
            81_920,
            0,
            24_576,
            1,
            Some(57_344)
        ));
        assert!(!evaluate_gpu_vram_budget(
            1,
            81_920,
            0,
            24_576,
            1,
            Some(57_345)
        ));
        assert!(!evaluate_gpu_vram_budget(1, 81_920, 0, 24_576, 1, None));
        assert!(evaluate_gpu_vram_budget(2, 81_920, 1, 81_920, 1, None));
        assert!(!evaluate_gpu_vram_budget(2, 81_920, 2, 0, 1, None));
        // Legacy node (per_gpu_vram_mib == 0) preserves whole-GPU slot accounting.
        assert!(evaluate_gpu_vram_budget(2, 0, 1, 0, 1, None));
        assert!(!evaluate_gpu_vram_budget(2, 0, 2, 0, 1, None));

        // Walk full preemption -> freeze -> admit -> release -> hysteresis -> stale-fence -> resume.
        let mut s = GpuBackfillState::new(80_000, 40_000, 2).expect("init");
        assert!(GpuBackfillFsm::step(&s, &GpuBackfillEvent::BackfillStart).is_err());
        s = GpuBackfillFsm::step(&s, &GpuBackfillEvent::IdleTick)
            .expect("tick 1")
            .state;
        assert!(GpuBackfillFsm::step(&s, &GpuBackfillEvent::BackfillStart).is_err());
        s = GpuBackfillFsm::step(&s, &GpuBackfillEvent::IdleTick)
            .expect("tick 2")
            .state;
        s = GpuBackfillFsm::step(&s, &GpuBackfillEvent::BackfillStart)
            .expect("start")
            .state;
        assert_eq!(s.backfill, BackfillGpuPhase::Running);
        assert_eq!(s.backfill_vram_mib, 40_000);

        // NVML pressure freezes running backfill; duplicate pressure is idempotent Noop.
        let out =
            GpuBackfillFsm::step(&s, &GpuBackfillEvent::NvmlPressure(true)).expect("nvml freeze");
        assert_eq!(
            out.effects,
            vec![GpuBackfillEffect::FreezeBackfillCuda { fence: 2 }]
        );
        s = out.state;
        let dup = GpuBackfillFsm::step(&s, &GpuBackfillEvent::NvmlPressure(true)).expect("dup");
        assert_eq!(dup.effects, Vec::new());
        // Freeze failure keeps Freezing and requests retry.
        let retry =
            GpuBackfillFsm::step(&s, &GpuBackfillEvent::BackfillFreezeFailed).expect("retry");
        assert_eq!(
            retry.effects,
            vec![GpuBackfillEffect::FreezeBackfillCuda { fence: 2 }]
        );
        s = GpuBackfillFsm::step(&s, &GpuBackfillEvent::BackfillFreezeSucceeded)
            .expect("frozen")
            .state;
        assert_eq!(s.backfill, BackfillGpuPhase::Frozen);
        assert_eq!(s.backfill_vram_mib, 0);
        // Clear NVML pressure, wait 2 idle ticks, resume cleanly.
        s = GpuBackfillFsm::step(&s, &GpuBackfillEvent::NvmlPressure(false))
            .expect("clear")
            .state;
        s = GpuBackfillFsm::step(&s, &GpuBackfillEvent::IdleTick)
            .expect("t1")
            .state;
        s = GpuBackfillFsm::step(&s, &GpuBackfillEvent::IdleTick)
            .expect("t2")
            .state;
        let out =
            GpuBackfillFsm::step(&s, &GpuBackfillEvent::BackfillBeginResume).expect("begin resume");
        let fence = match out.effects[0] {
            GpuBackfillEffect::ResumeBackfillCuda { fence } => fence,
            other => panic!("unexpected {other:?}"),
        };
        s = GpuBackfillFsm::step(
            &out.state,
            &GpuBackfillEvent::BackfillResumeSucceeded { fence },
        )
        .expect("resumed")
        .state;
        assert_eq!(s.backfill, BackfillGpuPhase::Running);

        // Interactive needing 80 GiB triggers freeze and immediate admission upon completion.
        let out = GpuBackfillFsm::step(
            &s,
            &GpuBackfillEvent::InteractiveArrive { vram_mib: 80_000 },
        )
        .expect("arrive");
        assert!(matches!(
            out.effects.as_slice(),
            [GpuBackfillEffect::FreezeBackfillCuda { .. }]
        ));
        s = out.state;
        let out = GpuBackfillFsm::step(&s, &GpuBackfillEvent::BackfillFreezeSucceeded)
            .expect("freeze done");
        assert_eq!(
            out.effects,
            vec![GpuBackfillEffect::AdmitInteractive { vram_mib: 80_000 }]
        );
        s = out.state;
        assert_eq!(s.interactive, InteractiveGpuPhase::Running);

        // Release interactive -> wait 2 idle ticks -> begin resume -> gap busy arrives mid-resume.
        s = GpuBackfillFsm::step(&s, &GpuBackfillEvent::InteractiveRelease)
            .expect("release")
            .state;
        s = GpuBackfillFsm::step(&s, &GpuBackfillEvent::IdleTick)
            .expect("t1")
            .state;
        s = GpuBackfillFsm::step(&s, &GpuBackfillEvent::IdleTick)
            .expect("t2")
            .state;
        let out = GpuBackfillFsm::step(&s, &GpuBackfillEvent::BackfillBeginResume)
            .expect("begin resume 2");
        let stale_fence = match out.effects[0] {
            GpuBackfillEffect::ResumeBackfillCuda { fence } => fence,
            other => panic!("unexpected {other:?}"),
        };
        s = GpuBackfillFsm::step(&out.state, &GpuBackfillEvent::GapSignal(GpuGapSignal::Busy))
            .expect("gap busy")
            .state;
        let out = GpuBackfillFsm::step(
            &s,
            &GpuBackfillEvent::BackfillResumeSucceeded { fence: stale_fence },
        )
        .expect("stale resume fenced");
        assert_eq!(
            out.effects,
            vec![GpuBackfillEffect::RejectStaleResume { fence: stale_fence }]
        );
        assert_eq!(out.state.backfill, BackfillGpuPhase::Frozen);
        assert_eq!(out.state.backfill_vram_mib, 0);

        // Duplicate GapSignal(Busy) is an idempotent Noop without advancing preempt_fence.
        let fence_before_dup = out.state.preempt_fence;
        let dup_busy =
            GpuBackfillFsm::step(&out.state, &GpuBackfillEvent::GapSignal(GpuGapSignal::Busy))
                .expect("dup busy");
        assert_eq!(dup_busy.state.preempt_fence, fence_before_dup);
        assert_eq!(dup_busy.effects, Vec::new());

        // InteractiveArrive validates 0 and > total_vram_mib fail-closed, and admits directly
        // when fractional interactive + running backfill fits within total_vram_mib.
        let mut s2 = GpuBackfillState::new(80_000, 40_000, 1).expect("init 2");
        assert!(
            GpuBackfillFsm::step(&s2, &GpuBackfillEvent::InteractiveArrive { vram_mib: 0 })
                .is_err()
        );
        assert!(
            GpuBackfillFsm::step(
                &s2,
                &GpuBackfillEvent::InteractiveArrive { vram_mib: 80_001 }
            )
            .is_err()
        );
        s2 = GpuBackfillFsm::step(&s2, &GpuBackfillEvent::IdleTick)
            .expect("t")
            .state;
        s2 = GpuBackfillFsm::step(&s2, &GpuBackfillEvent::BackfillStart)
            .expect("start")
            .state;
        let co_out = GpuBackfillFsm::step(
            &s2,
            &GpuBackfillEvent::InteractiveArrive { vram_mib: 40_000 },
        )
        .expect("co-located interactive fits");
        assert_eq!(
            co_out.effects,
            vec![GpuBackfillEffect::AdmitInteractive { vram_mib: 40_000 }]
        );
        assert_eq!(co_out.state.backfill, BackfillGpuPhase::Running);
        assert_eq!(co_out.state.interactive, InteractiveGpuPhase::Running);

        // BackfillResumeFailed while an interactive workload is WaitingPreempt admits interactive.
        let mut s3 = out.state;
        s3 = GpuBackfillFsm::step(&s3, &GpuBackfillEvent::GapSignal(GpuGapSignal::Idle))
            .expect("idle")
            .state;
        s3 = GpuBackfillFsm::step(&s3, &GpuBackfillEvent::IdleTick)
            .expect("t1")
            .state;
        s3 = GpuBackfillFsm::step(&s3, &GpuBackfillEvent::IdleTick)
            .expect("t2")
            .state;
        s3 = GpuBackfillFsm::step(&s3, &GpuBackfillEvent::BackfillBeginResume)
            .expect("begin")
            .state;
        s3 = GpuBackfillFsm::step(
            &s3,
            &GpuBackfillEvent::InteractiveArrive { vram_mib: 80_000 },
        )
        .expect("wait during resume")
        .state;
        let fail_out = GpuBackfillFsm::step(&s3, &GpuBackfillEvent::BackfillResumeFailed)
            .expect("resume failed admits waiting interactive");
        assert_eq!(
            fail_out.effects,
            vec![GpuBackfillEffect::AdmitInteractive { vram_mib: 80_000 }]
        );
        assert_eq!(fail_out.state.interactive, InteractiveGpuPhase::Running);
    }

    #[test]
    fn gpu_backfill_step_boundary_and_defense_in_depth_guards() {
        // 1. IdleTick clamps at required_idle_samples (never overshoots when already saturated).
        let mut s = GpuBackfillState::new(80_000, 40_000, 2).expect("init");
        s = GpuBackfillFsm::step(&s, &GpuBackfillEvent::IdleTick)
            .expect("t1")
            .state;
        s = GpuBackfillFsm::step(&s, &GpuBackfillEvent::IdleTick)
            .expect("t2")
            .state;
        s = GpuBackfillFsm::step(&s, &GpuBackfillEvent::IdleTick)
            .expect("t3 clamp")
            .state;
        assert_eq!(s.idle_hysteresis_samples, 2);

        // 1b. IdleTick resets hysteresis whenever gap_busy or nvml_pressure is active individually.
        let mut s_gap = s.clone();
        s_gap.gap_busy = true;
        let s_gap_after = GpuBackfillFsm::step(&s_gap, &GpuBackfillEvent::IdleTick)
            .expect("gap busy idle tick")
            .state;
        assert_eq!(s_gap_after.idle_hysteresis_samples, 0);

        let mut s_nvml = s.clone();
        s_nvml.nvml_pressure = true;
        let s_nvml_after = GpuBackfillFsm::step(&s_nvml, &GpuBackfillEvent::IdleTick)
            .expect("nvml pressure idle tick")
            .state;
        assert_eq!(s_nvml_after.idle_hysteresis_samples, 0);

        // 2. BackfillBeginResume rejects Frozen state lacking checkpoint_ready.
        let mut frozen_no_ckpt = s;
        frozen_no_ckpt.backfill = BackfillGpuPhase::Frozen;
        frozen_no_ckpt.checkpoint_ready = false;
        assert!(
            GpuBackfillFsm::step(&frozen_no_ckpt, &GpuBackfillEvent::BackfillBeginResume).is_err()
        );

        // 3. BackfillResumeSucceeded rejects each defense-in-depth condition independently.
        let mut base_resuming = GpuBackfillState::new(80_000, 40_000, 1).expect("init");
        base_resuming.backfill = BackfillGpuPhase::Resuming;
        base_resuming.checkpoint_ready = true;
        base_resuming.preempt_fence = 5;
        base_resuming.resume_fence = 5;

        // 3a. fence == preempt_fence but fence != resume_fence
        let mut stale_resume_fence = base_resuming.clone();
        stale_resume_fence.resume_fence = 4;
        let out = GpuBackfillFsm::step(
            &stale_resume_fence,
            &GpuBackfillEvent::BackfillResumeSucceeded { fence: 5 },
        )
        .expect("reject mismatched resume_fence");
        assert_eq!(out.state.backfill, BackfillGpuPhase::Frozen);
        assert_eq!(
            out.effects,
            vec![GpuBackfillEffect::RejectStaleResume { fence: 5 }]
        );

        // 3b. fences match, but interactive != Idle
        let mut active_interactive = base_resuming.clone();
        active_interactive.interactive = InteractiveGpuPhase::Running;
        active_interactive.interactive_vram_mib = 20_000;
        let out = GpuBackfillFsm::step(
            &active_interactive,
            &GpuBackfillEvent::BackfillResumeSucceeded { fence: 5 },
        )
        .expect("reject active interactive");
        assert_eq!(out.state.backfill, BackfillGpuPhase::Frozen);

        // 3c. fences match, interactive Idle, but gap_busy == true
        let mut busy_gap = base_resuming.clone();
        busy_gap.gap_busy = true;
        let out = GpuBackfillFsm::step(
            &busy_gap,
            &GpuBackfillEvent::BackfillResumeSucceeded { fence: 5 },
        )
        .expect("reject gap_busy");
        assert_eq!(out.state.backfill, BackfillGpuPhase::Frozen);

        // 3d. fences match, interactive Idle, gap_busy == false, but nvml_pressure == true
        let mut pressured = base_resuming;
        pressured.nvml_pressure = true;
        let out = GpuBackfillFsm::step(
            &pressured,
            &GpuBackfillEvent::BackfillResumeSucceeded { fence: 5 },
        )
        .expect("reject nvml_pressure");
        assert_eq!(out.state.backfill, BackfillGpuPhase::Frozen);
    }
}
