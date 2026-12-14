//! Sub-100ms strictly-consistent live migration node runtime (Issue #246,
//! ADR-025, `INV-S35`, `INV-L22`).
//!
//! All lifecycle safety invariants are delegated directly to the ILVM-verified
//! pure Sans-I/O [`LiveMigrationPipelineFsm`] in `mabox-core`. This module
//! provides the impure node shell:
//! 1. [`BoundedShmStagingPool`]: hard-quota `/dev/shm` staging pool with host
//!    85% RAM guardrail, RAII cleanup + byte refund on drop, and transparent
//!    fallback to local `NVMe` (`StagingMedium::NvmeFallback`).
//! 2. [`LiveMigrationPipelineRunner`]: executes a single migration through
//!    `LiveMigrationPipelineFsm`, streaming the Golden-Snapshot diff via
//!    multi-core `256 KiB` LZ4 + single-pass inline SHA-256 (`mabox-storage::live_stream`)
//!    with `85–90%` NIC token-bucket pacing and strictly post-cutover async CAS import.
//! 3. [`DecoupledMigrationDrainController`]: strictly decouples `1–2` active
//!    freeze/cutover slots from `1–2` (steady) / `4–8` (emergency drain) prep
//!    slots with round-robin target fan-out across destination hosts.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use mabox_core::fsm::live_migration::{
    DEFAULT_SHM_QUOTA_BYTES, HostMigrationPacingInput, LiveMigrationEvent,
    LiveMigrationPipelineFsm, LiveMigrationPipelineState, MigrationPacingPlan, NextPrecopyDecision,
    PrecopyDecisionInput, PrecopyStrategy, StagingMedium, decide_next_precopy_round,
    decide_precopy_strategy, plan_staging_and_pacing,
};
use mabox_core::fsm::{PureStateMachine, StepOutcome};
use mabox_protocol::{BulkPriorityClass, BulkTransferQos};
use mabox_storage::{
    INCOMPRESSIBLE_BYPASS_PCT, LIVE_STREAM_BLOCK_BYTES, LiveStreamEncodeConfig, LiveStreamStats,
    decode_live_stream, encode_live_stream,
};

/// Default pacing slice size (256 KiB) for token-bucket NIC bandwidth capping.
const PACING_CHUNK_BYTES: usize = 256 * 1024;

/// Probes host physical RAM utilization percentage (`0..=100`).
///
/// On Linux reads `/proc/meminfo` (`MemTotal` / `MemAvailable`). On non-Linux
/// platforms returns `0` so unit tests and cross-platform builds remain
/// deterministic without OS-specific syscalls.
#[must_use]
pub fn probe_host_ram_used_pct() -> u8 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(contents) = fs::read_to_string("/proc/meminfo") {
            return parse_proc_meminfo_used_pct(&contents).unwrap_or(100);
        }
        100
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Parses Linux `/proc/meminfo` text into physical RAM utilization percentage (`0..=100`).
#[must_use]
pub fn parse_proc_meminfo_used_pct(meminfo: &str) -> Option<u8> {
    let mut mem_total_kb: Option<u64> = None;
    let mut mem_avail_kb: Option<u64> = None;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            mem_total_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            mem_avail_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok());
        }
    }
    let total = mem_total_kb?;
    if total == 0 {
        return None;
    }
    let avail = mem_avail_kb.unwrap_or(0).min(total);
    let used = total.saturating_sub(avail);
    let pct = ((u128::from(used) * 100) / u128::from(total)).min(100) as u8;
    Some(pct)
}

/// Bounded `/dev/shm` staging pool with hard byte quota, 85% host RAM guardrail,
/// and transparent `NVMe` scratch fallback (`INV-S35`, `INV-L22`).
#[derive(Debug)]
pub struct BoundedShmStagingPool {
    shm_root: Option<PathBuf>,
    nvme_fallback_root: PathBuf,
    quota_bytes: u64,
    reserved_bytes: Mutex<u64>,
    ram_used_pct_override: Option<u8>,
    next_seq: AtomicU64,
}

impl BoundedShmStagingPool {
    /// Creates a new staging pool backed by `shm_root` (when available) and
    /// `nvme_fallback_root` for transparent fallback.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `nvme_fallback_root` cannot be created.
    pub fn new(
        shm_root: Option<PathBuf>,
        nvme_fallback_root: PathBuf,
        quota_bytes: u64,
    ) -> io::Result<Self> {
        fs::create_dir_all(&nvme_fallback_root)?;
        let usable_shm = match shm_root {
            Some(path) if fs::create_dir_all(&path).is_ok() => Some(path),
            _ => None,
        };
        Ok(Self {
            shm_root: usable_shm,
            nvme_fallback_root,
            quota_bytes,
            reserved_bytes: Mutex::new(0),
            ram_used_pct_override: None,
            next_seq: AtomicU64::new(1),
        })
    }

    /// Creates a pool using standard defaults (`DEFAULT_SHM_QUOTA_BYTES = 512 MiB`,
    /// `/dev/shm/mabox-live-mig` on Linux when present).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `nvme_fallback_root` cannot be created.
    pub fn with_defaults(nvme_fallback_root: PathBuf) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let shm_root = Path::new("/dev/shm")
            .is_dir()
            .then(|| PathBuf::from("/dev/shm/mabox-live-mig"));
        #[cfg(not(target_os = "linux"))]
        let shm_root = None;

        Self::new(shm_root, nvme_fallback_root, DEFAULT_SHM_QUOTA_BYTES)
    }

    /// Overrides the host RAM utilization probe (primarily for deterministic testing).
    #[must_use]
    pub const fn with_ram_used_pct_override(mut self, pct: u8) -> Self {
        self.ram_used_pct_override = Some(pct);
        self
    }

    /// Returns the configured `/dev/shm` hard quota in bytes.
    #[must_use]
    pub const fn quota_bytes(&self) -> u64 {
        self.quota_bytes
    }

    /// Returns the currently reserved `/dev/shm` bytes across active staging guards.
    #[must_use]
    pub fn reserved_bytes(&self) -> u64 {
        *self
            .reserved_bytes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Returns whether `/dev/shm` is currently available on this host.
    #[must_use]
    pub const fn has_shm_root(&self) -> bool {
        self.shm_root.is_some()
    }

    /// Reserves a staging file path for `sandbox_id` using the pure Ring-1
    /// [`plan_staging_and_pacing`] policy. Automatically falls back to local `NVMe`
    /// when `/dev/shm` is unavailable, host RAM exceeds 85%, or quota is full.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the staging directory cannot be prepared.
    pub fn reserve(
        self: &Arc<Self>,
        sandbox_id: &str,
        estimated_diff_bytes: u64,
        host_cpus: usize,
        link_capacity_mbps: u64,
        emergency_drain: bool,
    ) -> io::Result<(StagingGuard, MigrationPacingPlan)> {
        let host_ram_used_pct = self
            .ram_used_pct_override
            .unwrap_or_else(probe_host_ram_used_pct);
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let safe_id: String = sandbox_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let file_name = format!("mig-{safe_id}-{seq}.diff");

        let mut reserved = self
            .reserved_bytes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let plan = plan_staging_and_pacing(&HostMigrationPacingInput {
            host_logical_cpus: host_cpus,
            emergency_drain,
            link_capacity_mbps,
            shm_available: self.shm_root.is_some(),
            host_ram_used_pct,
            shm_used_bytes: *reserved,
            shm_quota_bytes: self.quota_bytes,
            diff_bytes: estimated_diff_bytes,
        });

        let (medium, path, reserved_for_guard) = match (plan.staging_medium, &self.shm_root) {
            (StagingMedium::ShmBounded, Some(shm_dir)) => {
                *reserved = reserved.saturating_add(estimated_diff_bytes);
                (
                    StagingMedium::ShmBounded,
                    shm_dir.join(&file_name),
                    estimated_diff_bytes,
                )
            }
            _ => (
                StagingMedium::NvmeFallback,
                self.nvme_fallback_root.join(&file_name),
                0,
            ),
        };
        drop(reserved);

        Ok((
            StagingGuard {
                pool: Arc::clone(self),
                path,
                medium,
                reserved_bytes: reserved_for_guard,
            },
            plan,
        ))
    }

    fn release_bytes(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let mut reserved = self
            .reserved_bytes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *reserved = reserved.saturating_sub(bytes);
    }
}

/// RAII guard for a staged migration diff file. Dropping this guard removes the
/// staged file (best effort) and refunds any reserved `/dev/shm` bytes to
/// [`BoundedShmStagingPool`], guaranteeing zero resource leaks (`INV-S35`, `INV-L22`).
#[derive(Debug)]
pub struct StagingGuard {
    pool: Arc<BoundedShmStagingPool>,
    path: PathBuf,
    medium: StagingMedium,
    reserved_bytes: u64,
}

impl StagingGuard {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub const fn medium(&self) -> StagingMedium {
        self.medium
    }

    #[must_use]
    pub const fn reserved_bytes(&self) -> u64 {
        self.reserved_bytes
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        self.pool.release_bytes(self.reserved_bytes);
    }
}

/// Token-bucket paced writer enforcing the `85–90%` NIC bandwidth cap
/// (`BulkTransferQos::bandwidth_max_mbps`) so bulk migrations never starve
/// neighbor sandboxes.
pub struct PacedWriter<W: Write> {
    inner: W,
    bytes_per_sec_cap: u64,
    bytes_written: u64,
    started_at: Instant,
}

fn compute_pacing_sleep_micros(
    bytes_written: u64,
    bytes_per_sec_cap: u64,
    elapsed_micros: u128,
) -> u64 {
    if bytes_per_sec_cap == 0 || bytes_written == 0 {
        return 0;
    }
    let expected_micros = (u128::from(bytes_written) * 1_000_000) / u128::from(bytes_per_sec_cap);
    if expected_micros > elapsed_micros {
        let sleep_micros = u64::try_from(expected_micros - elapsed_micros).unwrap_or(u64::MAX);
        if sleep_micros >= 50 {
            return sleep_micros;
        }
    }
    0
}

impl<W: Write> PacedWriter<W> {
    #[must_use]
    pub fn new(inner: W, qos: &BulkTransferQos) -> Self {
        let cap_mbps = qos.bandwidth_max_mbps.unwrap_or(0);
        let bytes_per_sec_cap = cap_mbps.saturating_mul(1_000_000) / 8;
        Self {
            inner,
            bytes_per_sec_cap,
            bytes_written: 0,
            started_at: Instant::now(),
        }
    }

    #[must_use]
    pub fn into_inner(self) -> W {
        self.inner
    }

    fn pace_if_needed(&self) {
        let sleep_micros = compute_pacing_sleep_micros(
            self.bytes_written,
            self.bytes_per_sec_cap,
            self.started_at.elapsed().as_micros(),
        );
        if sleep_micros > 0 {
            std::thread::sleep(Duration::from_micros(sleep_micros));
        }
    }
}

impl<W: Write> Write for PacedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let slice_len = if self.bytes_per_sec_cap > 0 {
            buf.len().min(PACING_CHUNK_BYTES)
        } else {
            buf.len()
        };
        let written = self.inner.write(&buf[..slice_len])?;
        self.bytes_written = self.bytes_written.saturating_add(written as u64);
        self.pace_if_needed();
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Metrics returned by [`MigrationStageDriver::prepare_and_warm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrepEstimate {
    pub estimated_diff_bytes: u64,
    pub estimated_pipeline_bytes_per_sec: u64,
    pub fixed_overhead_ms: u64,
    pub pulse_overhead_ms: u64,
}

/// Result of one optional pulsed pre-copy round.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrecopyPulseMetrics {
    pub remaining_diff_bytes: u64,
    pub pulse_elapsed_ms: u64,
}

/// Imperative runtime driver boundary plugged into [`LiveMigrationPipelineRunner`].
pub trait MigrationStageDriver: Send + Sync {
    /// Prep phase (outside freeze): drop clean guest page cache & warm target
    /// Golden Snapshot base mapping.
    ///
    /// # Errors
    ///
    /// Returns a reason string if target warming fails.
    fn prepare_and_warm(&self, sandbox_id: &str, target_node: &str)
    -> Result<PrepEstimate, String>;

    /// Optional adaptive pulsed pre-copy round (outside final freeze).
    ///
    /// # Errors
    ///
    /// Returns a reason string if the pre-copy pulse fails.
    fn run_precopy_pulse(
        &self,
        sandbox_id: &str,
        target_node: &str,
        round: u8,
    ) -> Result<PrecopyPulseMetrics, String>;

    /// Freeze phase: pauses source sandbox and writes its Golden-Snapshot base-diff
    /// into `staging_path` (which resides in bounded `/dev/shm` or `NVMe` fallback).
    ///
    /// # Errors
    ///
    /// Returns a reason string if pausing or capturing the diff fails.
    fn capture_frozen_diff(&self, sandbox_id: &str, staging_path: &Path) -> Result<u64, String>;

    /// Transfers an encoded `MBLZ4S01` stream from source to target and writes
    /// the decoded verified diff to `target_decoded_path`. Default implementation
    /// runs an in-process streaming `encode_live_stream` -> `PacedWriter` ->
    /// `decode_live_stream` loopback; network drivers override with peer TCP /
    /// `BulkMemory` streams.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on transport failure or inline SHA-256 mismatch.
    fn stream_and_verify_diff(
        &self,
        _sandbox_id: &str,
        _target_node: &str,
        source_staging_path: &Path,
        target_decoded_path: &Path,
        encode_config: LiveStreamEncodeConfig,
        qos: &BulkTransferQos,
    ) -> io::Result<LiveStreamStats> {
        let src = BufReader::new(File::open(source_staging_path)?);
        let mut wire = PacedWriter::new(Vec::new(), qos);
        let enc_stats = encode_live_stream(src, &mut wire, encode_config)?;
        let wire_buf = wire.into_inner();
        let dst = BufWriter::new(File::create(target_decoded_path)?);
        let dec_stats = decode_live_stream(io::Cursor::new(wire_buf), dst)?;
        if dec_stats.sha256 != enc_stats.sha256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "live stream decode digest diverged from encoder",
            ));
        }
        Ok(dec_stats)
    }

    /// Monotonic control-plane CAS `owner_epoch` commit + permanent source fence.
    ///
    /// # Errors
    ///
    /// Returns a reason string if CAS fails or control plane rejects the epoch.
    fn commit_owner_epoch(
        &self,
        sandbox_id: &str,
        target_node: &str,
        expected_epoch: u64,
        new_epoch: u64,
        verified_sha256: &str,
    ) -> Result<(), String>;

    /// Hydrates target sandbox from Golden Snapshot + verified diff and resumes it.
    ///
    /// # Errors
    ///
    /// Returns a reason string if target hydration fails.
    fn hydrate_and_resume_target(
        &self,
        sandbox_id: &str,
        target_node: &str,
        decoded_diff_path: &Path,
        new_epoch: u64,
    ) -> Result<(), String>;

    /// Resumes source sandbox cleanly on any pre-cutover failure (`INV-S35`).
    fn resume_source_on_abort(&self, sandbox_id: &str);

    /// Strictly post-cutover asynchronous CAS import handoff (outside freeze window).
    fn enqueue_async_cas_import(
        &self,
        sandbox_id: &str,
        target_node: &str,
        verified_sha256: String,
        raw_bytes: u64,
    );
}

/// Request describing one sandbox to migrate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveMigrationJob {
    pub sandbox_id: String,
    pub current_owner_epoch: u64,
    pub remaining_deadline_ms: Option<u64>,
    pub emergency_drain: bool,
}

/// Detailed timing and verification receipt for a completed live migration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveMigrationReceipt {
    pub sandbox_id: String,
    pub target_node: String,
    pub new_owner_epoch: u64,
    pub staging_medium: StagingMedium,
    pub precopy_strategy: PrecopyStrategy,
    pub precopy_rounds: u8,
    pub raw_diff_bytes: u64,
    pub wire_bytes: u64,
    pub lz4_blocks: u64,
    pub raw_bypass_blocks: u64,
    pub sha256_hex: String,
    pub prep_ms: u64,
    pub precopy_ms: u64,
    pub freeze_ms: u64,
    pub total_ms: u64,
    pub async_cas_queued: bool,
}

/// Error returned when a migration aborts cleanly back to source or fails after cutover.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LiveMigrationRunError {
    AbortedToSource {
        sandbox_id: String,
        reason: String,
    },
    PostCutoverHydrateFailed {
        sandbox_id: String,
        new_owner_epoch: u64,
        reason: String,
    },
}

/// Simple blocking counting semaphore with RAII permit for decoupled `prep` and
/// `freeze` concurrency slots.
#[derive(Debug)]
struct SlotSemaphore {
    state: Mutex<usize>,
    cvar: Condvar,
    capacity: usize,
}

struct SlotPermit<'a> {
    sem: &'a SlotSemaphore,
}

impl SlotSemaphore {
    fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            state: Mutex::new(cap),
            cvar: Condvar::new(),
            capacity: cap,
        }
    }

    fn acquire(&self) -> SlotPermit<'_> {
        let mut avail = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *avail == 0 {
            avail = self
                .cvar
                .wait(avail)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *avail -= 1;
        SlotPermit { sem: self }
    }

    fn capacity(&self) -> usize {
        self.capacity
    }

    fn in_use(&self) -> usize {
        let avail = *self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.capacity.saturating_sub(avail)
    }
}

impl Drop for SlotPermit<'_> {
    fn drop(&mut self) {
        let mut avail = self
            .sem
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *avail = (*avail + 1).min(self.sem.capacity);
        self.sem.cvar.notify_one();
    }
}

/// Batch drain telemetry proving decoupled `1–2` freeze slots and `4–8` prep
/// concurrency across multi-sandbox host drains.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DrainBatchReport {
    pub max_prep_concurrency: usize,
    pub max_freeze_slots: usize,
    pub peak_observed_freeze_slots: usize,
    pub total_wall_ms: u64,
    pub succeeded: Vec<LiveMigrationReceipt>,
    pub failed: Vec<LiveMigrationRunError>,
}

/// Node-side decoupled live migration drain controller (`ADR-025`, `INV-S35`, `INV-L22`).
pub struct DecoupledMigrationDrainController {
    staging_pool: Arc<BoundedShmStagingPool>,
    target_decode_root: PathBuf,
    host_cpus: usize,
    link_capacity_mbps: u64,
    prep_semaphore: SlotSemaphore,
    freeze_semaphore: SlotSemaphore,
    peak_freeze_slots: Mutex<usize>,
    emergency_drain: bool,
}

impl DecoupledMigrationDrainController {
    /// Creates a zero-config drain controller sized from host topology and link speed.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `target_decode_root` cannot be created.
    pub fn new(
        staging_pool: Arc<BoundedShmStagingPool>,
        target_decode_root: PathBuf,
        host_cpus: usize,
        link_capacity_mbps: u64,
        emergency_drain: bool,
    ) -> io::Result<Self> {
        fs::create_dir_all(&target_decode_root)?;
        let baseline_plan = plan_staging_and_pacing(&HostMigrationPacingInput {
            host_logical_cpus: host_cpus,
            emergency_drain,
            link_capacity_mbps,
            shm_available: staging_pool.has_shm_root(),
            host_ram_used_pct: 0,
            shm_used_bytes: 0,
            shm_quota_bytes: staging_pool.quota_bytes(),
            diff_bytes: 1,
        });
        Ok(Self {
            staging_pool,
            target_decode_root,
            host_cpus: host_cpus.max(1),
            link_capacity_mbps,
            prep_semaphore: SlotSemaphore::new(baseline_plan.max_prep_concurrency),
            freeze_semaphore: SlotSemaphore::new(baseline_plan.max_freeze_slots),
            peak_freeze_slots: Mutex::new(0),
            emergency_drain,
        })
    }

    #[must_use]
    pub fn max_prep_concurrency(&self) -> usize {
        self.prep_semaphore.capacity()
    }

    #[must_use]
    pub fn max_freeze_slots(&self) -> usize {
        self.freeze_semaphore.capacity()
    }

    /// Runs a single live migration strictly driven by [`LiveMigrationPipelineFsm`].
    ///
    /// # Errors
    ///
    /// Returns [`LiveMigrationRunError::AbortedToSource`] if any pre-cutover step
    /// fails (source is resumed and staging is reclaimed), or
    /// [`LiveMigrationRunError::PostCutoverHydrateFailed`] if target hydrate fails
    /// after monotonic epoch cutover.
    #[allow(clippy::too_many_lines)]
    pub fn migrate_one<D: MigrationStageDriver>(
        &self,
        job: &LiveMigrationJob,
        target_node: &str,
        driver: &D,
    ) -> Result<LiveMigrationReceipt, LiveMigrationRunError> {
        let overall_start = Instant::now();
        let mut fsm_state = LiveMigrationPipelineState::new_idle(
            job.current_owner_epoch,
            self.staging_pool.quota_bytes(),
        );

        // 1. Acquire prep slot (decoupled from freeze slot!).
        let prep_permit = self.prep_semaphore.acquire();
        let prep_start = Instant::now();
        let prep_estimate = match driver.prepare_and_warm(&job.sandbox_id, target_node) {
            Ok(est) => est,
            Err(reason) => {
                return Err(LiveMigrationRunError::AbortedToSource {
                    sandbox_id: job.sandbox_id.clone(),
                    reason: format!("prep failed: {reason}"),
                });
            }
        };

        let strategy = decide_precopy_strategy(&PrecopyDecisionInput {
            diff_bytes: prep_estimate.estimated_diff_bytes,
            pipeline_bytes_per_sec: prep_estimate.estimated_pipeline_bytes_per_sec,
            fixed_overhead_ms: prep_estimate.fixed_overhead_ms,
            pulse_overhead_ms: prep_estimate.pulse_overhead_ms,
            remaining_deadline_ms: job.remaining_deadline_ms,
            emergency_drain: job.emergency_drain || self.emergency_drain,
        });
        let deadline_tight = matches!(strategy, PrecopyStrategy::DirectDeadlineGate { .. });
        let StepOutcome { state: s1, .. } = LiveMigrationPipelineFsm::step(
            &fsm_state,
            &LiveMigrationEvent::BeginPrep { deadline_tight },
        )
        .map_err(|err| LiveMigrationRunError::AbortedToSource {
            sandbox_id: job.sandbox_id.clone(),
            reason: format!("fsm BeginPrep rejected: {err:?}"),
        })?;
        fsm_state = s1;
        let prep_ms = u64::try_from(prep_start.elapsed().as_millis()).unwrap_or(u64::MAX);

        // 2. Optional adaptive pulsed pre-copy (outside freeze slot, bounded <= 2 rounds).
        let precopy_start = Instant::now();
        let mut current_diff_bytes = prep_estimate.estimated_diff_bytes;
        if let PrecopyStrategy::AdaptivePulsed { max_rounds, .. } = strategy {
            let mut prev_diff = current_diff_bytes;
            for round_idx in 0..max_rounds {
                let StepOutcome { state: sp, .. } = LiveMigrationPipelineFsm::step(
                    &fsm_state,
                    &LiveMigrationEvent::RunPrecopyPulse {
                        expected_round: round_idx,
                    },
                )
                .map_err(|err| {
                    let _ = LiveMigrationPipelineFsm::step(
                        &fsm_state,
                        &LiveMigrationEvent::AbortPreCutover,
                    );
                    LiveMigrationRunError::AbortedToSource {
                        sandbox_id: job.sandbox_id.clone(),
                        reason: format!("fsm RunPrecopyPulse rejected: {err:?}"),
                    }
                })?;
                fsm_state = sp;

                match driver.run_precopy_pulse(&job.sandbox_id, target_node, round_idx + 1) {
                    Ok(pulse) => {
                        current_diff_bytes = pulse.remaining_diff_bytes;
                        let next_decision = decide_next_precopy_round(
                            round_idx + 1,
                            prev_diff,
                            pulse.remaining_diff_bytes,
                            prep_estimate.estimated_pipeline_bytes_per_sec,
                        );
                        prev_diff = pulse.remaining_diff_bytes;
                        if next_decision == NextPrecopyDecision::CutoverNow {
                            break;
                        }
                    }
                    Err(reason) => {
                        let _ = LiveMigrationPipelineFsm::step(
                            &fsm_state,
                            &LiveMigrationEvent::AbortPreCutover,
                        );
                        driver.resume_source_on_abort(&job.sandbox_id);
                        return Err(LiveMigrationRunError::AbortedToSource {
                            sandbox_id: job.sandbox_id.clone(),
                            reason: format!("precopy pulse failed: {reason}"),
                        });
                    }
                }
            }
        }
        let precopy_ms = u64::try_from(precopy_start.elapsed().as_millis()).unwrap_or(u64::MAX);

        // Release prep slot BEFORE waiting on the strictly-bounded 1–2 freeze slots.
        drop(prep_permit);

        // 3. Acquire freeze slot (max 1–2 concurrent).
        let freeze_permit = self.freeze_semaphore.acquire();
        {
            let active = self.freeze_semaphore.in_use();
            let mut peak = self
                .peak_freeze_slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if active > *peak {
                *peak = active;
            }
        }

        // Reserve bounded /dev/shm or transparent NVMe fallback via RAII StagingGuard.
        let (staging_guard, pacing_plan) = self
            .staging_pool
            .reserve(
                &job.sandbox_id,
                current_diff_bytes.max(1),
                self.host_cpus,
                self.link_capacity_mbps,
                job.emergency_drain || self.emergency_drain,
            )
            .map_err(|err| {
                let _ = LiveMigrationPipelineFsm::step(
                    &fsm_state,
                    &LiveMigrationEvent::AbortPreCutover,
                );
                LiveMigrationRunError::AbortedToSource {
                    sandbox_id: job.sandbox_id.clone(),
                    reason: format!("staging reserve failed: {err}"),
                }
            })?;

        let StepOutcome { state: sf, .. } = LiveMigrationPipelineFsm::step(
            &fsm_state,
            &LiveMigrationEvent::FreezeAndStream {
                diff_bytes: staging_guard.reserved_bytes(),
                host_shm_available: staging_guard.medium() == StagingMedium::ShmBounded,
            },
        )
        .map_err(|err| {
            let _ =
                LiveMigrationPipelineFsm::step(&fsm_state, &LiveMigrationEvent::AbortPreCutover);
            LiveMigrationRunError::AbortedToSource {
                sandbox_id: job.sandbox_id.clone(),
                reason: format!("fsm FreezeAndStream rejected: {err:?}"),
            }
        })?;
        fsm_state = sf;
        let staging_medium = staging_guard.medium();

        // Start the strict freeze window timer right before pausing source!
        let freeze_start = Instant::now();
        if let Err(reason) = driver.capture_frozen_diff(&job.sandbox_id, staging_guard.path()) {
            let _ =
                LiveMigrationPipelineFsm::step(&fsm_state, &LiveMigrationEvent::AbortPreCutover);
            drop(staging_guard);
            drop(freeze_permit);
            driver.resume_source_on_abort(&job.sandbox_id);
            return Err(LiveMigrationRunError::AbortedToSource {
                sandbox_id: job.sandbox_id.clone(),
                reason: format!("capture frozen diff failed: {reason}"),
            });
        }

        let target_decoded_path = self.target_decode_root.join(format!(
            "decoded-{}-{}.diff",
            job.sandbox_id.replace('/', "_"),
            job.current_owner_epoch
        ));
        let qos = BulkTransferQos {
            priority_class: if job.emergency_drain || self.emergency_drain {
                BulkPriorityClass::Interactive
            } else {
                BulkPriorityClass::Background
            },
            bandwidth_min_mbps: None,
            bandwidth_max_mbps: (pacing_plan.paced_bandwidth_mbps > 0)
                .then_some(pacing_plan.paced_bandwidth_mbps),
        };
        let encode_config = LiveStreamEncodeConfig {
            block_bytes: LIVE_STREAM_BLOCK_BYTES,
            worker_threads: pacing_plan.lz4_worker_threads,
            bypass_threshold_pct: INCOMPRESSIBLE_BYPASS_PCT,
        };

        let stream_stats = match driver.stream_and_verify_diff(
            &job.sandbox_id,
            target_node,
            staging_guard.path(),
            &target_decoded_path,
            encode_config,
            &qos,
        ) {
            Ok(stats) => {
                let StepOutcome { state: sv, .. } = LiveMigrationPipelineFsm::step(
                    &fsm_state,
                    &LiveMigrationEvent::CompleteSha256Verify {
                        digest_matched: true,
                    },
                )
                .map_err(|err| {
                    let _ = fs::remove_file(&target_decoded_path);
                    driver.resume_source_on_abort(&job.sandbox_id);
                    LiveMigrationRunError::AbortedToSource {
                        sandbox_id: job.sandbox_id.clone(),
                        reason: format!("fsm CompleteSha256Verify rejected: {err:?}"),
                    }
                })?;
                fsm_state = sv;
                stats
            }
            Err(err) => {
                let _ = LiveMigrationPipelineFsm::step(
                    &fsm_state,
                    &LiveMigrationEvent::CompleteSha256Verify {
                        digest_matched: false,
                    },
                );
                let _ = fs::remove_file(&target_decoded_path);
                drop(staging_guard);
                drop(freeze_permit);
                driver.resume_source_on_abort(&job.sandbox_id);
                return Err(LiveMigrationRunError::AbortedToSource {
                    sandbox_id: job.sandbox_id.clone(),
                    reason: format!("stream/SHA-256 verification failed: {err}"),
                });
            }
        };

        // 4. Monotonic control-plane epoch cutover + permanent source fence.
        let StepOutcome { state: sc, .. } = LiveMigrationPipelineFsm::step(
            &fsm_state,
            &LiveMigrationEvent::CommitMonotonicCutover {
                expected_epoch: job.current_owner_epoch,
            },
        )
        .map_err(|err| {
            let _ = fs::remove_file(&target_decoded_path);
            driver.resume_source_on_abort(&job.sandbox_id);
            LiveMigrationRunError::AbortedToSource {
                sandbox_id: job.sandbox_id.clone(),
                reason: format!("fsm CommitMonotonicCutover rejected: {err:?}"),
            }
        })?;
        if let Err(reason) = driver.commit_owner_epoch(
            &job.sandbox_id,
            target_node,
            job.current_owner_epoch,
            sc.owner_epoch,
            &stream_stats.sha256_hex,
        ) {
            let _ =
                LiveMigrationPipelineFsm::step(&fsm_state, &LiveMigrationEvent::AbortPreCutover);
            let _ = fs::remove_file(&target_decoded_path);
            drop(staging_guard);
            drop(freeze_permit);
            driver.resume_source_on_abort(&job.sandbox_id);
            return Err(LiveMigrationRunError::AbortedToSource {
                sandbox_id: job.sandbox_id.clone(),
                reason: format!("control-plane epoch CAS failed: {reason}"),
            });
        }
        fsm_state = sc;

        // 5. Hydrate & resume target (rollback forbidden after monotonic cutover!).
        if let Err(reason) = driver.hydrate_and_resume_target(
            &job.sandbox_id,
            target_node,
            &target_decoded_path,
            fsm_state.owner_epoch,
        ) {
            let _ = fs::remove_file(&target_decoded_path);
            return Err(LiveMigrationRunError::PostCutoverHydrateFailed {
                sandbox_id: job.sandbox_id.clone(),
                new_owner_epoch: fsm_state.owner_epoch,
                reason,
            });
        }

        let freeze_ms = u64::try_from(freeze_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let StepOutcome { state: sr, .. } =
            LiveMigrationPipelineFsm::step(&fsm_state, &LiveMigrationEvent::HydrateAndResumeTarget)
                .map_err(|err| LiveMigrationRunError::PostCutoverHydrateFailed {
                    sandbox_id: job.sandbox_id.clone(),
                    new_owner_epoch: fsm_state.owner_epoch,
                    reason: format!("fsm HydrateAndResumeTarget rejected: {err:?}"),
                })?;
        fsm_state = sr;

        // Reclaim staging and freeze slot IMMEDIATELY upon target resume.
        let _ = fs::remove_file(&target_decoded_path);
        drop(staging_guard);
        drop(freeze_permit);

        // 6. Strictly post-cutover async CAS import (outside freeze window!).
        driver.enqueue_async_cas_import(
            &job.sandbox_id,
            target_node,
            stream_stats.sha256_hex.clone(),
            stream_stats.raw_bytes,
        );

        Ok(LiveMigrationReceipt {
            sandbox_id: job.sandbox_id.clone(),
            target_node: target_node.to_owned(),
            new_owner_epoch: fsm_state.owner_epoch,
            staging_medium,
            precopy_strategy: strategy,
            precopy_rounds: fsm_state.precopy_rounds,
            raw_diff_bytes: stream_stats.raw_bytes,
            wire_bytes: stream_stats.wire_bytes,
            lz4_blocks: stream_stats.lz4_blocks,
            raw_bypass_blocks: stream_stats.raw_bypass_blocks,
            sha256_hex: stream_stats.sha256_hex,
            prep_ms,
            precopy_ms,
            freeze_ms,
            total_ms: u64::try_from(overall_start.elapsed().as_millis()).unwrap_or(u64::MAX),
            async_cas_queued: fsm_state.async_cas_queued,
        })
    }

    /// Executes a bulk multi-sandbox drain with decoupled prep (`1–2` or `4–8`)
    /// and freeze (`1–2`) pipelines plus round-robin target fan-out across
    /// `target_nodes`.
    pub fn drain_batch<D: MigrationStageDriver>(
        &self,
        jobs: &[LiveMigrationJob],
        target_nodes: &[String],
        driver: &D,
    ) -> DrainBatchReport {
        let start = Instant::now();
        if jobs.is_empty() || target_nodes.is_empty() {
            return DrainBatchReport {
                max_prep_concurrency: self.max_prep_concurrency(),
                max_freeze_slots: self.max_freeze_slots(),
                peak_observed_freeze_slots: 0,
                total_wall_ms: 0,
                succeeded: Vec::new(),
                failed: Vec::new(),
            };
        }

        let results: Vec<Result<LiveMigrationReceipt, LiveMigrationRunError>> =
            std::thread::scope(|scope| {
                let handles: Vec<_> = jobs
                    .iter()
                    .enumerate()
                    .map(|(idx, job)| {
                        let target = &target_nodes[idx % target_nodes.len()];
                        scope.spawn(move || self.migrate_one(job, target, driver))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| {
                        h.join().unwrap_or_else(|_| {
                            Err(LiveMigrationRunError::AbortedToSource {
                                sandbox_id: "unknown".to_owned(),
                                reason: "migration worker panicked".to_owned(),
                            })
                        })
                    })
                    .collect()
            });

        let mut succeeded = Vec::new();
        let mut failed = Vec::new();
        for res in results {
            match res {
                Ok(receipt) => succeeded.push(receipt),
                Err(err) => failed.push(err),
            }
        }
        let peak_observed_freeze_slots = *self
            .peak_freeze_slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        DrainBatchReport {
            max_prep_concurrency: self.max_prep_concurrency(),
            max_freeze_slots: self.max_freeze_slots(),
            peak_observed_freeze_slots,
            total_wall_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            succeeded,
            failed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    struct SyntheticMigrationDriver {
        diff_bytes: usize,
        estimated_diff_override: Option<u64>,
        corrupt_stream: AtomicBool,
        cas_fail: AtomicBool,
        prep_delay_ms: u64,
        freeze_delay_ms: u64,
        aborted_resumes: AtomicUsize,
        async_cas_enqueued: AtomicUsize,
        precopy_rounds_seen: Mutex<Vec<u8>>,
    }

    impl SyntheticMigrationDriver {
        fn new(diff_bytes: usize) -> Self {
            Self {
                diff_bytes,
                estimated_diff_override: None,
                corrupt_stream: AtomicBool::new(false),
                cas_fail: AtomicBool::new(false),
                prep_delay_ms: 0,
                freeze_delay_ms: 0,
                aborted_resumes: AtomicUsize::new(0),
                async_cas_enqueued: AtomicUsize::new(0),
                precopy_rounds_seen: Mutex::new(Vec::new()),
            }
        }
    }

    impl MigrationStageDriver for SyntheticMigrationDriver {
        fn prepare_and_warm(
            &self,
            _sandbox_id: &str,
            _target_node: &str,
        ) -> Result<PrepEstimate, String> {
            if self.prep_delay_ms > 0 {
                std::thread::sleep(Duration::from_millis(self.prep_delay_ms));
            }
            Ok(PrepEstimate {
                estimated_diff_bytes: self
                    .estimated_diff_override
                    .unwrap_or(self.diff_bytes as u64),
                estimated_pipeline_bytes_per_sec: 1_000_000_000,
                fixed_overhead_ms: 15,
                pulse_overhead_ms: 20,
            })
        }

        fn run_precopy_pulse(
            &self,
            _sandbox_id: &str,
            _target_node: &str,
            round: u8,
        ) -> Result<PrecopyPulseMetrics, String> {
            self.precopy_rounds_seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(round);
            Ok(PrecopyPulseMetrics {
                remaining_diff_bytes: (self.diff_bytes / 8) as u64,
                pulse_elapsed_ms: 5,
            })
        }

        fn capture_frozen_diff(
            &self,
            _sandbox_id: &str,
            staging_path: &Path,
        ) -> Result<u64, String> {
            if self.freeze_delay_ms > 0 {
                std::thread::sleep(Duration::from_millis(self.freeze_delay_ms));
            }
            let payload = vec![0x5a_u8; self.diff_bytes];
            fs::write(staging_path, &payload).map_err(|e| e.to_string())?;
            Ok(payload.len() as u64)
        }

        fn stream_and_verify_diff(
            &self,
            _sandbox_id: &str,
            _target_node: &str,
            source_staging_path: &Path,
            target_decoded_path: &Path,
            encode_config: LiveStreamEncodeConfig,
            qos: &BulkTransferQos,
        ) -> io::Result<LiveStreamStats> {
            let src = BufReader::new(File::open(source_staging_path)?);
            let mut wire = PacedWriter::new(Vec::new(), qos);
            let _ = encode_live_stream(src, &mut wire, encode_config)?;
            let mut wire_buf = wire.into_inner();
            if self.corrupt_stream.load(Ordering::Relaxed) {
                let last = wire_buf.len() - 1;
                wire_buf[last] ^= 0xff;
            }
            let dst = BufWriter::new(File::create(target_decoded_path)?);
            decode_live_stream(io::Cursor::new(wire_buf), dst)
        }

        fn commit_owner_epoch(
            &self,
            _sandbox_id: &str,
            _target_node: &str,
            expected_epoch: u64,
            new_epoch: u64,
            _verified_sha256: &str,
        ) -> Result<(), String> {
            if self.cas_fail.load(Ordering::Relaxed) {
                return Err("control-plane CAS conflict".to_owned());
            }
            if new_epoch != expected_epoch + 1 {
                return Err("non-monotonic epoch".to_owned());
            }
            Ok(())
        }

        fn hydrate_and_resume_target(
            &self,
            _sandbox_id: &str,
            _target_node: &str,
            decoded_diff_path: &Path,
            _new_epoch: u64,
        ) -> Result<(), String> {
            let meta = fs::metadata(decoded_diff_path).map_err(|e| e.to_string())?;
            if meta.len() != self.diff_bytes as u64 {
                return Err("decoded diff size mismatch".to_owned());
            }
            Ok(())
        }

        fn resume_source_on_abort(&self, _sandbox_id: &str) {
            self.aborted_resumes.fetch_add(1, Ordering::Relaxed);
        }

        fn enqueue_async_cas_import(
            &self,
            _sandbox_id: &str,
            _target_node: &str,
            _verified_sha256: String,
            _raw_bytes: u64,
        ) {
            self.async_cas_enqueued.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("mabox-live-mig-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn meminfo_parser_handles_normal_and_high_pressure() {
        let low = "MemTotal:       16384000 kB\nMemAvailable:   12288000 kB\n";
        assert_eq!(parse_proc_meminfo_used_pct(low), Some(25));

        let high = "MemTotal:       16384000 kB\nMemAvailable:    1638400 kB\n";
        assert_eq!(parse_proc_meminfo_used_pct(high), Some(90));
        assert_eq!(parse_proc_meminfo_used_pct("MemTotal: 0 kB\n"), None);
    }

    #[test]
    fn bounded_shm_pool_enforces_quota_ram_guardrail_and_raii_refund() {
        let root = temp_dir("shm-pool");
        let shm_dir = root.join("shm");
        let nvme_dir = root.join("nvme");

        let pool = Arc::new(
            BoundedShmStagingPool::new(Some(shm_dir), nvme_dir.clone(), 1024 * 1024)
                .expect("pool")
                .with_ram_used_pct_override(50),
        );

        let (g1, _) = pool
            .reserve("sb-1", 600 * 1024, 16, 10_000, false)
            .expect("g1");
        assert_eq!(g1.medium(), StagingMedium::ShmBounded);
        assert_eq!(pool.reserved_bytes(), 600 * 1024);

        // Second reservation exceeds 1 MiB quota -> transparent NVMe fallback.
        let (g2, _) = pool
            .reserve("sb-2", 600 * 1024, 16, 10_000, false)
            .expect("g2");
        assert_eq!(g2.medium(), StagingMedium::NvmeFallback);
        assert_eq!(pool.reserved_bytes(), 600 * 1024);

        // Drop g1 -> full byte refund and file cleanup.
        fs::write(g1.path(), b"temp").expect("write staged");
        let g1_path = g1.path().to_path_buf();
        drop(g1);
        assert_eq!(pool.reserved_bytes(), 0);
        assert!(!g1_path.exists());
        drop(g2);

        // Host RAM >= 85% -> forced NVMe fallback even when quota is empty.
        let hot_pool = Arc::new(
            BoundedShmStagingPool::new(Some(root.join("shm2")), nvme_dir, 1024 * 1024)
                .expect("hot pool")
                .with_ram_used_pct_override(85),
        );
        let (g3, _) = hot_pool
            .reserve("sb-3", 64 * 1024, 16, 10_000, false)
            .expect("g3");
        assert_eq!(g3.medium(), StagingMedium::NvmeFallback);
        assert_eq!(hot_pool.reserved_bytes(), 0);
        drop(g3);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn single_migration_happy_path_corrupt_abort_and_cas_abort() {
        let root = temp_dir("single");
        let pool = Arc::new(
            BoundedShmStagingPool::new(Some(root.join("shm")), root.join("nvme"), 64 * 1024 * 1024)
                .expect("pool")
                .with_ram_used_pct_override(40),
        );
        let ctrl = DecoupledMigrationDrainController::new(
            Arc::clone(&pool),
            root.join("decoded"),
            16,
            0, // unthrottled in unit test
            false,
        )
        .expect("controller");

        let driver = SyntheticMigrationDriver::new(512 * 1024);
        let job = LiveMigrationJob {
            sandbox_id: "sb-alpha".to_owned(),
            current_owner_epoch: 1,
            remaining_deadline_ms: None,
            emergency_drain: false,
        };
        let receipt = ctrl
            .migrate_one(&job, "node-b", &driver)
            .expect("happy path migration");
        assert_eq!(receipt.new_owner_epoch, 2);
        assert_eq!(receipt.staging_medium, StagingMedium::ShmBounded);
        assert_eq!(receipt.raw_diff_bytes, 512 * 1024);
        assert!(receipt.wire_bytes < receipt.raw_diff_bytes);
        assert!(receipt.async_cas_queued);
        assert_eq!(driver.async_cas_enqueued.load(Ordering::Relaxed), 1);
        assert_eq!(pool.reserved_bytes(), 0);

        // Corrupt stream -> aborted cleanly to source, zero /dev/shm leak, no CAS enqueue.
        driver.corrupt_stream.store(true, Ordering::Relaxed);
        let err = ctrl
            .migrate_one(&job, "node-b", &driver)
            .expect_err("corrupt stream must abort");
        assert!(matches!(err, LiveMigrationRunError::AbortedToSource { .. }));
        assert_eq!(driver.aborted_resumes.load(Ordering::Relaxed), 1);
        assert_eq!(driver.async_cas_enqueued.load(Ordering::Relaxed), 1);
        assert_eq!(pool.reserved_bytes(), 0);

        // Control-plane CAS failure -> aborted cleanly to source, zero /dev/shm leak.
        driver.corrupt_stream.store(false, Ordering::Relaxed);
        driver.cas_fail.store(true, Ordering::Relaxed);
        let err2 = ctrl
            .migrate_one(&job, "node-b", &driver)
            .expect_err("CAS failure must abort");
        assert!(matches!(
            err2,
            LiveMigrationRunError::AbortedToSource { .. }
        ));
        assert_eq!(driver.aborted_resumes.load(Ordering::Relaxed), 2);
        assert_eq!(pool.reserved_bytes(), 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn decoupled_emergency_drain_caps_freeze_slots_and_fans_out_targets() {
        let root = temp_dir("drain");
        let pool = Arc::new(
            BoundedShmStagingPool::new(
                Some(root.join("shm")),
                root.join("nvme"),
                128 * 1024 * 1024,
            )
            .expect("pool")
            .with_ram_used_pct_override(30),
        );
        let ctrl = DecoupledMigrationDrainController::new(
            Arc::clone(&pool),
            root.join("decoded"),
            32,
            0,
            true,
        )
        .expect("controller");
        assert_eq!(ctrl.max_freeze_slots(), 2);
        assert_eq!(ctrl.max_prep_concurrency(), 8);

        let mut driver = SyntheticMigrationDriver::new(256 * 1024);
        driver.prep_delay_ms = 5;
        driver.freeze_delay_ms = 5;

        let jobs: Vec<LiveMigrationJob> = (0..12)
            .map(|i| LiveMigrationJob {
                sandbox_id: format!("sb-{i:02}"),
                current_owner_epoch: 1,
                remaining_deadline_ms: Some(15_000),
                emergency_drain: true,
            })
            .collect();
        let targets = vec![
            "node-1".to_owned(),
            "node-2".to_owned(),
            "node-3".to_owned(),
        ];

        let report = ctrl.drain_batch(&jobs, &targets, &driver);
        assert_eq!(report.failed, []);
        assert_eq!(report.succeeded.len(), 12);
        assert!(report.peak_observed_freeze_slots <= 2);
        assert!(report.peak_observed_freeze_slots >= 1);
        assert_eq!(pool.reserved_bytes(), 0);

        // Verify round-robin fan-out hit all 3 target hosts evenly (4 each).
        for t in &targets {
            let count = report
                .succeeded
                .iter()
                .filter(|r| &r.target_node == t)
                .count();
            assert_eq!(count, 4);
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pacing_probe_quota_sanitization_and_adaptive_precopy_rounds_verified() {
        assert_eq!(PACING_CHUNK_BYTES, 262_144);
        #[cfg(target_os = "linux")]
        {
            let pct = probe_host_ram_used_pct();
            assert!((2..=100).contains(&pct), "linux RAM pct={pct}");
        }
        #[cfg(not(target_os = "linux"))]
        assert_eq!(probe_host_ram_used_pct(), 0);

        // Pure pacing sleep math kills `/ -> *`, `/ -> %`, `== -> !=`, and `< 50` thresholds.
        assert_eq!(compute_pacing_sleep_micros(0, 1_000_000, 0), 0);
        assert_eq!(compute_pacing_sleep_micros(1_000, 0, 0), 0);
        assert_eq!(compute_pacing_sleep_micros(1_000, 1_000_000, 0), 1_000);
        assert_eq!(compute_pacing_sleep_micros(1_000, 1_000_000, 960), 0); // 40us < 50us threshold
        assert_eq!(compute_pacing_sleep_micros(1_000, 1_000_000, 950), 50); // exact 50us threshold

        // PacedWriter respects bandwidth cap and writes full payload cleanly.
        let capped_qos = BulkTransferQos {
            priority_class: BulkPriorityClass::Background,
            bandwidth_min_mbps: None,
            bandwidth_max_mbps: Some(800), // 100 MB/s
        };
        let mut pw = PacedWriter::new(Vec::new(), &capped_qos);
        let sample = vec![0x33_u8; 4096];
        pw.write_all(&sample).expect("paced write");
        pw.flush().expect("paced flush");
        assert_eq!(pw.into_inner(), sample);

        // Pool getters (`quota_bytes`, `has_shm_root`), `StagingGuard::reserved_bytes`, and filename sanitization.
        let root = temp_dir("extra-bounds");
        let shm_pool = Arc::new(
            BoundedShmStagingPool::new(Some(root.join("shm")), root.join("nvme"), 2 * 1024 * 1024)
                .expect("shm pool")
                .with_ram_used_pct_override(20),
        );
        assert_eq!(shm_pool.quota_bytes(), 2 * 1024 * 1024);
        assert!(shm_pool.has_shm_root());
        let (g_san, _) = shm_pool
            .reserve("sb-1_ok/bad", 128 * 1024, 16, 10_000, false)
            .expect("reserve");
        assert_eq!(g_san.reserved_bytes(), 128 * 1024);
        let fname = g_san
            .path()
            .file_name()
            .and_then(|s| s.to_str())
            .expect("filename");
        assert!(fname.contains("sb-1_ok_bad"), "unexpected name {fname}");
        drop(g_san);

        let no_shm_pool = Arc::new(
            BoundedShmStagingPool::new(None, root.join("nvme2"), 2 * 1024 * 1024)
                .expect("no shm pool"),
        );
        assert!(!no_shm_pool.has_shm_root());
        let (g_nvme, _) = no_shm_pool
            .reserve("sb-nvme", 64 * 1024, 16, 10_000, false)
            .expect("nvme reserve");
        assert_eq!(g_nvme.reserved_bytes(), 0);
        drop(g_nvme);

        // AdaptivePulsed path exercises `run_precopy_pulse(..., round_idx + 1)` expecting round == 1,
        // and emergency_drain `job || ctrl` works when only job OR only ctrl is true.
        let steady_ctrl = DecoupledMigrationDrainController::new(
            Arc::clone(&shm_pool),
            root.join("dec-steady"),
            16,
            0,
            false,
        )
        .expect("steady ctrl");
        let mut precopy_driver = SyntheticMigrationDriver::new(128 * 1024);
        precopy_driver.estimated_diff_override = Some(300_000_000); // 300ms > 100ms -> AdaptivePulsed
        let r_pulse = steady_ctrl
            .migrate_one(
                &LiveMigrationJob {
                    sandbox_id: "sb-pulse".to_owned(),
                    current_owner_epoch: 1,
                    remaining_deadline_ms: None,
                    emergency_drain: false,
                },
                "node-p",
                &precopy_driver,
            )
            .expect("adaptive pulsed migration");
        assert_eq!(r_pulse.precopy_rounds, 1);
        assert_eq!(
            *precopy_driver
                .precopy_rounds_seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![1]
        );

        // Only job.emergency_drain=true on steady controller -> DirectDeadlineGate (0 pulses).
        let r_job_em = steady_ctrl
            .migrate_one(
                &LiveMigrationJob {
                    sandbox_id: "sb-job-em".to_owned(),
                    current_owner_epoch: 1,
                    remaining_deadline_ms: None,
                    emergency_drain: true,
                },
                "node-p",
                &precopy_driver,
            )
            .expect("job emergency drain");
        assert!(matches!(
            r_job_em.precopy_strategy,
            PrecopyStrategy::DirectDeadlineGate { .. }
        ));
        assert_eq!(r_job_em.precopy_rounds, 0);

        // Only ctrl.emergency_drain=true with job.emergency_drain=false -> DirectDeadlineGate.
        let em_ctrl = DecoupledMigrationDrainController::new(
            Arc::clone(&shm_pool),
            root.join("dec-em"),
            16,
            0,
            true,
        )
        .expect("em ctrl");
        let r_ctrl_em = em_ctrl
            .migrate_one(
                &LiveMigrationJob {
                    sandbox_id: "sb-ctrl-em".to_owned(),
                    current_owner_epoch: 1,
                    remaining_deadline_ms: None,
                    emergency_drain: false,
                },
                "node-p",
                &precopy_driver,
            )
            .expect("ctrl emergency drain");
        assert!(matches!(
            r_ctrl_em.precopy_strategy,
            PrecopyStrategy::DirectDeadlineGate { .. }
        ));
        assert_eq!(r_ctrl_em.precopy_rounds, 0);

        // Empty drain_batch returns cleanly.
        let empty = em_ctrl.drain_batch(&[], &["node-p".to_owned()], &precopy_driver);
        assert_eq!(empty.succeeded, []);
        assert_eq!(empty.failed, []);

        let _ = fs::remove_dir_all(&root);
    }
}
