//! Thin node-side Fluid GPU Backfill Preemption Shell (Issue #273).
//!
//! All preemption, anti-thrash idle hysteresis, VRAM accounting, and monotonic
//! fence decisions live strictly inside the verified Sans-I/O Ring-1 FSM
//! [`mabox_core::fsm::node::GpuBackfillFsm`] (`INV-S36` / `INV-L23`).
//!
//! This module provides only the thin impure I/O shell connecting:
//! - High-priority interactive arrival/release hooks,
//! - NVML watermark polling (`free_vram_mib` / `gpu_util_pct`),
//! - Local gap-handshake file (`MABOX_GPU_GAP_SIGNAL_FILE`: `gpu_idle` / `gpu_busy`),
//! - Real NVIDIA `cuda-checkpoint` freeze/resume execution ([`CudaCheckpointBackfillHook`]).

use std::fs;
use std::path::Path;

use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::node::{
    BackfillGpuPhase, GpuBackfillEffect, GpuBackfillEvent, GpuBackfillFsm, GpuBackfillPolicy,
    GpuBackfillState, GpuGapSignal, NvmlWatermarkSample, evaluate_nvml_pressure,
    parse_gpu_gap_signal,
};

use crate::engine_kit::CudaCheckpointRunner;

/// Environment variable pointing to the local gap-handshake file where an
/// external host coordinator writes `gpu_idle` or `gpu_busy`.
pub const GPU_GAP_SIGNAL_FILE_ENV: &str = "MABOX_GPU_GAP_SIGNAL_FILE";

/// Side-effect hook invoked by [`GpuBackfillController`] to freeze a running
/// backfill workload's GPU VRAM to `~0 MiB` via `cuda-checkpoint` and resume it
/// once capacity returns.
pub trait GpuBackfillActionHook {
    /// Freezes the backfill CUDA context to `~0 MiB` VRAM for preemption `fence`.
    ///
    /// # Errors
    ///
    /// Returns an error string when locking or checkpointing CUDA fails.
    fn freeze_backfill(&mut self, fence: u64) -> Result<(), String>;

    /// Restores and unlocks the frozen backfill CUDA context for resume `fence`.
    ///
    /// # Errors
    ///
    /// Returns an error string when restoring or unlocking CUDA fails.
    fn resume_backfill(&mut self, fence: u64) -> Result<(), String>;
}

/// Real NVIDIA `cuda-checkpoint` backfill hook freezing and restoring a target
/// host PID via [`CudaCheckpointRunner`].
#[derive(Clone, Debug)]
pub struct CudaCheckpointBackfillHook {
    runner: CudaCheckpointRunner,
    pid: u32,
}

impl CudaCheckpointBackfillHook {
    /// Creates a `cuda-checkpoint` backfill hook targeting Linux host `pid`.
    #[must_use]
    pub const fn new(runner: CudaCheckpointRunner, pid: u32) -> Self {
        Self { runner, pid }
    }
}

impl GpuBackfillActionHook for CudaCheckpointBackfillHook {
    fn freeze_backfill(&mut self, _fence: u64) -> Result<(), String> {
        self.runner.lock(self.pid).map_err(|err| err.to_string())?;
        if let Err(err) = self.runner.checkpoint(self.pid) {
            let _ = self.runner.unlock(self.pid);
            return Err(err.to_string());
        }
        Ok(())
    }

    fn resume_backfill(&mut self, _fence: u64) -> Result<(), String> {
        self.runner
            .restore(self.pid, None)
            .map_err(|err| err.to_string())?;
        self.runner.unlock(self.pid).map_err(|err| err.to_string())
    }
}

/// Thin node-side coordinator wrapping [`GpuBackfillFsm`] and executing emitted
/// `cuda-checkpoint` freeze/resume intents through `H`.
#[derive(Debug)]
pub struct GpuBackfillController<H: GpuBackfillActionHook> {
    state: GpuBackfillState,
    policy: GpuBackfillPolicy,
    hook: H,
}

impl<H: GpuBackfillActionHook> GpuBackfillController<H> {
    /// Constructs a new backfill controller for a GPU with `total_vram_mib`
    /// hosting a backfill workload requiring `backfill_target_vram_mib`.
    ///
    /// # Errors
    ///
    /// Returns an error if the VRAM configuration is invalid.
    pub fn new(
        total_vram_mib: u32,
        backfill_target_vram_mib: u32,
        policy: GpuBackfillPolicy,
        hook: H,
    ) -> Result<Self, &'static str> {
        let state = GpuBackfillState::new(
            total_vram_mib,
            backfill_target_vram_mib,
            policy.resume_idle_samples,
        )?;
        Ok(Self {
            state,
            policy,
            hook,
        })
    }

    /// Returns the authoritative pure Ring-1 FSM state snapshot.
    #[must_use]
    pub const fn state(&self) -> &GpuBackfillState {
        &self.state
    }

    /// Returns a reference to the underlying action hook.
    #[must_use]
    pub const fn hook(&self) -> &H {
        &self.hook
    }

    fn apply_event(&mut self, event: GpuBackfillEvent) -> Result<Vec<GpuBackfillEffect>, String> {
        let outcome = GpuBackfillFsm::step(&self.state, &event).map_err(str::to_owned)?;
        self.state = outcome.state;
        let mut emitted = outcome.effects.clone();
        for effect in outcome.effects {
            match effect {
                GpuBackfillEffect::FreezeBackfillCuda { fence } => {
                    let follow_up = match self.hook.freeze_backfill(fence) {
                        Ok(()) => GpuBackfillEvent::BackfillFreezeSucceeded,
                        Err(_) => GpuBackfillEvent::BackfillFreezeFailed,
                    };
                    let next =
                        GpuBackfillFsm::step(&self.state, &follow_up).map_err(str::to_owned)?;
                    self.state = next.state;
                    emitted.extend(next.effects);
                }
                GpuBackfillEffect::ResumeBackfillCuda { fence } => {
                    let follow_up = match self.hook.resume_backfill(fence) {
                        Ok(()) => GpuBackfillEvent::BackfillResumeSucceeded { fence },
                        Err(_) => GpuBackfillEvent::BackfillResumeFailed,
                    };
                    let next =
                        GpuBackfillFsm::step(&self.state, &follow_up).map_err(str::to_owned)?;
                    self.state = next.state;
                    emitted.extend(next.effects);
                }
                GpuBackfillEffect::AdmitInteractive { .. }
                | GpuBackfillEffect::RejectStaleResume { .. } => {}
            }
        }
        Ok(emitted)
    }

    /// Trigger 1: High-priority interactive GPU workload arrival.
    ///
    /// # Errors
    ///
    /// Returns an error if an interactive workload is already active or VRAM exceeds GPU capacity.
    pub fn on_interactive_arrival(
        &mut self,
        vram_mib: u32,
    ) -> Result<Vec<GpuBackfillEffect>, String> {
        self.apply_event(GpuBackfillEvent::InteractiveArrive { vram_mib })
    }

    /// Releases the active high-priority interactive GPU workload.
    ///
    /// # Errors
    ///
    /// Returns an error if no interactive workload is currently running.
    pub fn on_interactive_released(&mut self) -> Result<(), String> {
        let _ = self.apply_event(GpuBackfillEvent::InteractiveRelease)?;
        Ok(())
    }

    /// Trigger 2: Applies one NVML watermark sample (`free_vram_mib` / `gpu_util_pct`),
    /// advancing anti-thrash idle hysteresis when clean and auto-resuming frozen
    /// backfill once hysteresis completes.
    ///
    /// # Errors
    ///
    /// Returns an error if an unexpected FSM transition occurs.
    pub fn poll_nvml_sample(
        &mut self,
        sample: NvmlWatermarkSample,
    ) -> Result<Vec<GpuBackfillEffect>, String> {
        let pressured = evaluate_nvml_pressure(sample, self.policy);
        let mut effects = self.apply_event(GpuBackfillEvent::NvmlPressure(pressured))?;
        effects.extend(self.apply_event(GpuBackfillEvent::IdleTick)?);
        if self.state.backfill == BackfillGpuPhase::Frozen && self.state.backfill_eligible() {
            effects.extend(self.apply_event(GpuBackfillEvent::BackfillBeginResume)?);
        }
        Ok(effects)
    }

    /// Trigger 3a: Direct local gap-handshake hook (`gpu_idle` / `gpu_busy`).
    ///
    /// # Errors
    ///
    /// Returns an error if the FSM rejects the signal.
    pub fn signal_gap(&mut self, signal: GpuGapSignal) -> Result<Vec<GpuBackfillEffect>, String> {
        self.apply_event(GpuBackfillEvent::GapSignal(signal))
    }

    /// Trigger 3b: Reads and applies the local gap-handshake file (`MABOX_GPU_GAP_SIGNAL_FILE`).
    /// Missing files default cleanly to `Noop` (`Ok(None)`); malformed contents fail closed to `Busy`.
    ///
    /// # Errors
    ///
    /// Returns an error on unexpected I/O failure other than `NotFound`.
    pub fn poll_gap_signal_file(&mut self, path: &Path) -> Result<Option<GpuGapSignal>, String> {
        let raw = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(format!("failed to read GPU gap signal file: {err}")),
        };
        let signal = parse_gpu_gap_signal(&raw).unwrap_or(GpuGapSignal::Busy);
        let _ = self.signal_gap(signal)?;
        Ok(Some(signal))
    }

    /// Starts an idle backfill workload or triggers a fenced resume of a frozen
    /// backfill workload once all hysteresis and busy/pressure gates pass.
    ///
    /// # Errors
    ///
    /// Returns an error if backfill is currently blocked or in an incompatible phase.
    pub fn try_start_or_resume_backfill(&mut self) -> Result<Vec<GpuBackfillEffect>, String> {
        match self.state.backfill {
            BackfillGpuPhase::Idle => self.apply_event(GpuBackfillEvent::BackfillStart),
            BackfillGpuPhase::Frozen => self.apply_event(GpuBackfillEvent::BackfillBeginResume),
            _ => Err("backfill is already running or transitioning".to_owned()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use mabox_core::fsm::node::InteractiveGpuPhase;

    use super::*;
    use crate::engine_kit::{parse_nvidia_smi_live_sample, probe_nvml_live_sample_with};

    #[derive(Default)]
    struct RecordingHook {
        freezes: Vec<u64>,
        resumes: Vec<u64>,
        fail_next_freeze: bool,
        fail_next_resume: bool,
    }

    impl GpuBackfillActionHook for RecordingHook {
        fn freeze_backfill(&mut self, fence: u64) -> Result<(), String> {
            self.freezes.push(fence);
            if self.fail_next_freeze {
                self.fail_next_freeze = false;
                return Err("transient freeze error".to_owned());
            }
            Ok(())
        }

        fn resume_backfill(&mut self, fence: u64) -> Result<(), String> {
            self.resumes.push(fence);
            if self.fail_next_resume {
                self.fail_next_resume = false;
                return Err("transient resume error".to_owned());
            }
            Ok(())
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn gpu_backfill_controller_drives_all_three_triggers_and_hysteresis_resume() {
        let policy = GpuBackfillPolicy {
            min_free_vram_mib: 4_096,
            max_gpu_util_pct: 20,
            resume_idle_samples: 2,
        };
        let mut ctrl = GpuBackfillController::new(81_920, 40_960, policy, RecordingHook::default())
            .expect("controller");

        let clean = NvmlWatermarkSample {
            free_vram_mib: 75_000,
            total_vram_mib: 81_920,
            gpu_util_pct: 5,
        };
        let pressured = NvmlWatermarkSample {
            free_vram_mib: 2_048,
            total_vram_mib: 81_920,
            gpu_util_pct: 85,
        };

        // Start blocked before hysteresis, succeeds after 2 clean NVML polls.
        assert!(ctrl.try_start_or_resume_backfill().is_err());
        ctrl.poll_nvml_sample(clean).expect("poll 1");
        assert!(ctrl.try_start_or_resume_backfill().is_err());
        ctrl.poll_nvml_sample(clean).expect("poll 2");
        ctrl.try_start_or_resume_backfill().expect("start backfill");
        assert_eq!(ctrl.state().backfill, BackfillGpuPhase::Running);
        assert_eq!(ctrl.state().backfill_vram_mib, 40_960);

        // Trigger 1: Interactive arrival needing 80 GiB freezes backfill to 0 MiB and admits interactive.
        let fx = ctrl.on_interactive_arrival(81_920).expect("arrive");
        assert!(
            fx.contains(&GpuBackfillEffect::AdmitInteractive { vram_mib: 81_920 }),
            "expected AdmitInteractive in {fx:?}"
        );
        assert_eq!(ctrl.state().backfill, BackfillGpuPhase::Frozen);
        assert_eq!(ctrl.state().backfill_vram_mib, 0);
        assert_eq!(ctrl.state().interactive, InteractiveGpuPhase::Running);
        assert_eq!(ctrl.hook().freezes.len(), 1);

        // Release interactive -> 1st clean NVML poll does NOT prematurely resume (anti-thrash),
        // 2nd clean NVML poll automatically resumes backfill!
        ctrl.on_interactive_released().expect("release");
        ctrl.poll_nvml_sample(clean).expect("idle 1");
        assert_eq!(ctrl.state().backfill, BackfillGpuPhase::Frozen);
        ctrl.poll_nvml_sample(clean).expect("idle 2");
        assert_eq!(ctrl.state().backfill, BackfillGpuPhase::Running);
        assert_eq!(ctrl.hook().resumes.len(), 1);

        // Trigger 2: NVML watermark breach freezes running backfill immediately.
        ctrl.poll_nvml_sample(pressured).expect("nvml pressure");
        assert_eq!(ctrl.state().backfill, BackfillGpuPhase::Frozen);
        assert_eq!(ctrl.hook().freezes.len(), 2);

        // Recover via 2 clean polls -> backfill resumes.
        ctrl.poll_nvml_sample(clean).expect("clean 1");
        ctrl.poll_nvml_sample(clean).expect("clean 2");
        assert_eq!(ctrl.state().backfill, BackfillGpuPhase::Running);
        assert_eq!(ctrl.hook().resumes.len(), 2);

        // Trigger 3: Local gap-handshake signal file (`gpu_busy` -> freezes; malformed -> fail-closed busy; `gpu_idle` -> allows resume).
        let dir = std::env::temp_dir().join(format!("mabox-gap-signal-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        assert!(ctrl.poll_gap_signal_file(&dir).is_err());
        let sig_path = dir.join("gap.signal");
        assert_eq!(ctrl.poll_gap_signal_file(&sig_path).expect("missing"), None);

        fs::write(&sig_path, "gpu_busy\n").expect("write busy");
        assert_eq!(
            ctrl.poll_gap_signal_file(&sig_path).expect("busy"),
            Some(GpuGapSignal::Busy)
        );
        assert_eq!(ctrl.state().backfill, BackfillGpuPhase::Frozen);
        assert_eq!(ctrl.hook().freezes.len(), 3);

        // Malformed signal file fails closed to Busy.
        fs::write(&sig_path, "corrupted-value").expect("write malformed");
        assert_eq!(
            ctrl.poll_gap_signal_file(&sig_path).expect("malformed"),
            Some(GpuGapSignal::Busy)
        );

        fs::write(&sig_path, "gpu_idle\n").expect("write idle");
        assert_eq!(
            ctrl.poll_gap_signal_file(&sig_path).expect("idle"),
            Some(GpuGapSignal::Idle)
        );
        ctrl.poll_nvml_sample(clean).expect("idle tick 1");
        ctrl.poll_nvml_sample(clean).expect("idle tick 2");
        assert_eq!(ctrl.state().backfill, BackfillGpuPhase::Running);
        assert_eq!(ctrl.hook().resumes.len(), 3);

        // Explicit try_start_or_resume_backfill from Frozen state once hysteresis completes.
        ctrl.signal_gap(GpuGapSignal::Busy).expect("busy 2");
        assert_eq!(ctrl.state().backfill, BackfillGpuPhase::Frozen);
        ctrl.signal_gap(GpuGapSignal::Idle).expect("idle 2");
        ctrl.apply_event(GpuBackfillEvent::IdleTick).expect("t1");
        ctrl.apply_event(GpuBackfillEvent::IdleTick).expect("t2");
        ctrl.try_start_or_resume_backfill()
            .expect("explicit resume from Frozen");
        assert_eq!(ctrl.state().backfill, BackfillGpuPhase::Running);
        assert_eq!(ctrl.hook().resumes.len(), 4);

        // Transient freeze failure keeps backfill Freezing; transient resume failure keeps it Frozen.
        let mut fail_ctrl = GpuBackfillController::new(
            81_920,
            40_960,
            policy,
            RecordingHook {
                fail_next_freeze: true,
                fail_next_resume: true,
                ..RecordingHook::default()
            },
        )
        .expect("fail ctrl");
        fail_ctrl.poll_nvml_sample(clean).expect("f1");
        fail_ctrl.poll_nvml_sample(clean).expect("f2");
        fail_ctrl.try_start_or_resume_backfill().expect("f start");
        fail_ctrl
            .poll_nvml_sample(pressured)
            .expect("f freeze fail");
        assert_eq!(fail_ctrl.state().backfill, BackfillGpuPhase::Freezing);
        fail_ctrl
            .apply_event(GpuBackfillEvent::BackfillFreezeSucceeded)
            .expect("f freeze ok");
        fail_ctrl.poll_nvml_sample(clean).expect("f c1");
        fail_ctrl.poll_nvml_sample(clean).expect("f c2 fail resume");
        assert_eq!(fail_ctrl.state().backfill, BackfillGpuPhase::Frozen);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nvml_live_sample_parser_and_stub_cuda_checkpoint_hook_roundtrip() {
        let multi = "78000, 81920, 4\n64000, 81920, 100\n";
        let sample = parse_nvidia_smi_live_sample(multi).expect("parse multi");
        assert_eq!(sample.free_vram_mib, 64_000);
        assert_eq!(sample.total_vram_mib, 81_920);
        assert_eq!(sample.gpu_util_pct, 100);

        assert!(parse_nvidia_smi_live_sample("").is_err());
        assert!(parse_nvidia_smi_live_sample("100, 200").is_err());
        assert!(parse_nvidia_smi_live_sample("100, 200, 101").is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir().join(format!("mabox-nvml-live-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("mkdir");
            let smi_stub = dir.join("nvidia-smi.sh");
            fs::write(&smi_stub, "#!/bin/sh\necho '79500, 81920, 2'\n").expect("write smi");
            fs::set_permissions(&smi_stub, fs::Permissions::from_mode(0o755)).expect("chmod");
            let probed = probe_nvml_live_sample_with(&smi_stub).expect("probe live");
            assert_eq!(probed.free_vram_mib, 79_500);
            assert_eq!(probed.gpu_util_pct, 2);

            let log = dir.join("cc.log");
            let cc_stub = dir.join("cuda-checkpoint.sh");
            fs::write(
                &cc_stub,
                format!(
                    "#!/bin/sh\nif [ \"$1\" = \"--help\" ]; then echo '--action lock checkpoint restore unlock'; exit 0; fi\necho \"$*\" >> {}\nexit 0\n",
                    log.display()
                ),
            )
            .expect("write cc");
            fs::set_permissions(&cc_stub, fs::Permissions::from_mode(0o755)).expect("chmod cc");

            let runner = CudaCheckpointRunner::new(PathBuf::from(&cc_stub));
            let mut hook = CudaCheckpointBackfillHook::new(runner, 4242);
            hook.freeze_backfill(1).expect("freeze via stub");
            hook.resume_backfill(1).expect("resume via stub");
            let logged = fs::read_to_string(&log).expect("read log");
            assert!(logged.contains("--action lock --pid 4242"));
            assert!(logged.contains("--action checkpoint --pid 4242"));
            assert!(logged.contains("--action restore --pid 4242"));
            assert!(logged.contains("--action unlock --pid 4242"));

            let _ = fs::remove_dir_all(&dir);
        }
    }
}
