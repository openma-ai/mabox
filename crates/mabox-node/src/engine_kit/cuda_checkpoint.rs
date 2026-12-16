//! NVIDIA `cuda-checkpoint` host capability probe and process wrapper for L2
//! gVisor `--nvproxy` GPU VRAM snapshots & scale-to-zero (Issue #93).
//!
//! Provides:
//! - Pure, cross-platform testable parsers for `nvidia-smi` GPU architecture
//!   (`compute_cap` -> `"sm_XX"`), host driver version (`>= 550`), and VRAM
//!   footprint (`memory.total`).
//! - Injectable host probing (`probe_nvidia_gpu_capabilities_with`) so full
//!   verification runs without physical NVIDIA hardware.
//! - Clean [`CudaCheckpointRunner`] wrapper driving `cuda-checkpoint`
//!   (`--action lock`, `--action checkpoint`, `--action restore`,
//!   `--action unlock`, `--toggle`, `--get-state`) with injectable stub binaries.

use std::env;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use mabox_core::fsm::node::{
    MIN_CUDA_CHECKPOINT_DRIVER_MAJOR, NvidiaDriverVersion, normalize_gpu_arch,
};
use serde::{Deserialize, Serialize};

/// Parsed NVIDIA host GPU summary returned by `nvidia-smi` query parsing.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct NvidiaSmiProbe {
    /// Canonical compute architecture (`"sm_89"`, `"sm_90"`, etc.).
    pub gpu_arch: String,
    /// Full host NVIDIA driver version string (e.g. `"550.54.15"`).
    pub driver_version: String,
    /// Parsed NVIDIA driver major version.
    pub driver_major: u32,
    /// Parsed NVIDIA driver minor version.
    pub driver_minor: u32,
    /// Conservative minimum per-GPU VRAM capacity in MiB across probed GPUs.
    pub gpu_vram_mib: u32,
    /// Normalized GPU model name when reported by `nvidia-smi`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_model: Option<String>,
    /// Number of physical NVIDIA GPUs reported.
    pub gpu_count: u32,
}

/// Complete host probe summary for NVIDIA GPU & `cuda-checkpoint` support.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct NvidiaGpuProbeInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_major: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_minor: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_arch: Option<String>,
    #[serde(default)]
    pub gpu_vram_mib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_model: Option<String>,
    #[serde(default)]
    pub gpu_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cuda_checkpoint_bin: Option<PathBuf>,
    #[serde(default)]
    pub cuda_checkpoint_available: bool,
}

/// Parses CSV output from:
/// `nvidia-smi --query-gpu=compute_cap,driver_version,memory.total[,name] --format=csv,noheader,nounits`.
///
/// Fails closed on empty output, unparseable compute capability/driver/VRAM,
/// or heterogeneous GPU architectures across devices on the same host.
///
/// # Errors
///
/// Returns an actionable error string when the output cannot be safely parsed.
pub fn parse_nvidia_smi_query_output(stdout: &str) -> Result<NvidiaSmiProbe, String> {
    let mut gpu_arch: Option<String> = None;
    let mut driver_version: Option<String> = None;
    let mut driver_parsed: Option<NvidiaDriverVersion> = None;
    let mut min_vram_mib: Option<u32> = None;
    let mut gpu_model: Option<String> = None;
    let mut gpu_count = 0_u32;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        if parts.len() < 3 {
            return Err(format!(
                "malformed nvidia-smi query row (expected >= 3 columns): {line:?}"
            ));
        }
        let arch = normalize_gpu_arch(parts[0]).ok_or_else(|| {
            format!(
                "invalid GPU compute capability {:?} in nvidia-smi output",
                parts[0]
            )
        })?;
        let parsed_drv = NvidiaDriverVersion::parse(parts[1]).ok_or_else(|| {
            format!(
                "invalid NVIDIA driver version {:?} in nvidia-smi output",
                parts[1]
            )
        })?;
        let vram_mib = parse_vram_mib(parts[2])
            .ok_or_else(|| format!("invalid GPU VRAM {:?} in nvidia-smi output", parts[2]))?;
        let model = parts
            .get(3)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        if let Some(prev_arch) = &gpu_arch {
            if prev_arch != &arch {
                return Err(format!(
                    "heterogeneous GPU architectures on one host are unsupported for GPU checkpointing ({prev_arch} vs {arch})"
                ));
            }
        } else {
            gpu_arch = Some(arch);
        }

        if driver_version.is_none() {
            driver_version = Some(parts[1].to_owned());
            driver_parsed = Some(parsed_drv);
        }
        min_vram_mib = Some(min_vram_mib.map_or(vram_mib, |cur| cur.min(vram_mib)));
        if gpu_model.is_none() {
            gpu_model = model;
        }
        gpu_count = gpu_count.saturating_add(1);
    }

    if gpu_count == 0 {
        return Err("nvidia-smi returned zero GPU rows".to_owned());
    }
    let drv = driver_parsed.ok_or_else(|| "missing NVIDIA driver version".to_owned())?;
    Ok(NvidiaSmiProbe {
        gpu_arch: gpu_arch.ok_or_else(|| "missing GPU compute architecture".to_owned())?,
        driver_version: driver_version.ok_or_else(|| "missing driver string".to_owned())?,
        driver_major: drv.major,
        driver_minor: drv.minor,
        gpu_vram_mib: min_vram_mib.unwrap_or(0),
        gpu_model,
        gpu_count,
    })
}

fn parse_vram_mib(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(num_str) = trimmed
        .strip_suffix("MiB")
        .or_else(|| trimmed.strip_suffix("mib"))
        .or_else(|| trimmed.strip_suffix("MB"))
    {
        return num_str.trim().parse::<u32>().ok().filter(|&v| v > 0);
    }
    if let Some(num_str) = trimmed
        .strip_suffix("GiB")
        .or_else(|| trimmed.strip_suffix("gib"))
        .or_else(|| trimmed.strip_suffix("GB"))
    {
        return num_str
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|&v| v > 0)
            .map(|g| g.saturating_mul(1024));
    }
    trimmed.parse::<u32>().ok().filter(|&v| v > 0)
}

/// Parses live NVML telemetry rows emitted by
/// `nvidia-smi --query-gpu=memory.free,memory.total,utilization.gpu --format=csv,noheader,nounits`.
///
/// Aggregates conservatively across multi-GPU hosts using the minimum free/total
/// VRAM and maximum GPU utilization percentage so watermark preemption fails closed.
///
/// # Errors
///
/// Returns an error when stdout is empty or any row is malformed.
pub fn parse_nvidia_smi_live_sample(
    stdout: &str,
) -> Result<mabox_core::fsm::node::NvmlWatermarkSample, String> {
    let mut min_free: Option<u32> = None;
    let mut min_total: Option<u32> = None;
    let mut max_util: u8 = 0;
    let mut rows = 0_u32;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        if parts.len() < 3 {
            return Err(format!(
                "malformed nvidia-smi live telemetry row (expected >= 3 columns): {line:?}"
            ));
        }
        let free_mib = parts[0]
            .trim_end_matches("MiB")
            .trim()
            .parse::<u32>()
            .map_err(|_| format!("invalid free VRAM {:?} in nvidia-smi live output", parts[0]))?;
        let total_mib = parse_vram_mib(parts[1]).ok_or_else(|| {
            format!(
                "invalid total VRAM {:?} in nvidia-smi live output",
                parts[1]
            )
        })?;
        let util_raw = parts[2]
            .trim_end_matches('%')
            .trim()
            .parse::<u8>()
            .map_err(|_| format!("invalid GPU util {:?} in nvidia-smi live output", parts[2]))?;
        if util_raw > 100 {
            return Err(format!(
                "out-of-range GPU util {util_raw}% in nvidia-smi live output"
            ));
        }
        min_free = Some(min_free.map_or(free_mib, |prev| prev.min(free_mib)));
        min_total = Some(min_total.map_or(total_mib, |prev| prev.min(total_mib)));
        max_util = max_util.max(util_raw);
        rows = rows.saturating_add(1);
    }

    if rows == 0 {
        return Err("nvidia-smi live query returned zero GPU rows".to_owned());
    }
    Ok(mabox_core::fsm::node::NvmlWatermarkSample {
        free_vram_mib: min_free.unwrap_or(0),
        total_vram_mib: min_total.unwrap_or(0),
        gpu_util_pct: max_util,
    })
}

/// Probes live NVML VRAM/utilization telemetry using an explicit `nvidia-smi` binary path.
///
/// # Errors
///
/// Returns an error if `nvidia-smi` fails to execute or returns malformed output.
pub fn probe_nvml_live_sample_with(
    nvidia_smi_bin: &Path,
) -> Result<mabox_core::fsm::node::NvmlWatermarkSample, String> {
    let out = Command::new(nvidia_smi_bin)
        .args([
            "--query-gpu=memory.free,memory.total,utilization.gpu",
            "--format=csv,noheader,nounits",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|err| format!("failed to execute nvidia-smi live probe: {err}"))?;
    if !out.status.success() {
        return Err(format!(
            "nvidia-smi live probe failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let stdout = String::from_utf8(out.stdout)
        .map_err(|err| format!("nvidia-smi live output was not UTF-8: {err}"))?;
    parse_nvidia_smi_live_sample(&stdout)
}

/// Probes host NVIDIA driver version, GPU compute architecture (`sm_XX`), VRAM,
/// and `cuda-checkpoint` binary availability using explicit injectable tool
/// paths (enables deterministic cross-platform tests without physical GPUs).
#[must_use]
pub fn probe_nvidia_gpu_capabilities_with(
    nvidia_smi_bin: &Path,
    cuda_checkpoint_bin: Option<&Path>,
) -> NvidiaGpuProbeInfo {
    let smi_out = Command::new(nvidia_smi_bin)
        .args([
            "--query-gpu=compute_cap,driver_version,memory.total,name",
            "--format=csv,noheader,nounits",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();

    let parsed = match smi_out {
        Ok(output) if output.status.success() => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            parse_nvidia_smi_query_output(&stdout).ok()
        }
        _ => None,
    };

    let Some(smi) = parsed else {
        return NvidiaGpuProbeInfo::default();
    };

    let verified_cc_bin = cuda_checkpoint_bin
        .filter(|path| verify_cuda_checkpoint_binary(path))
        .map(Path::to_path_buf);

    let driver_supported = smi.driver_major >= MIN_CUDA_CHECKPOINT_DRIVER_MAJOR;
    let cuda_checkpoint_available = driver_supported && verified_cc_bin.is_some();

    NvidiaGpuProbeInfo {
        driver_version: Some(smi.driver_version),
        driver_major: Some(smi.driver_major),
        driver_minor: Some(smi.driver_minor),
        gpu_arch: Some(smi.gpu_arch),
        gpu_vram_mib: smi.gpu_vram_mib,
        gpu_model: smi.gpu_model,
        gpu_count: smi.gpu_count,
        cuda_checkpoint_bin: verified_cc_bin,
        cuda_checkpoint_available,
    }
}

/// Probes the local host's NVIDIA GPU and `cuda-checkpoint` availability.
///
/// On non-Linux hosts, returns default empty capabilities unless explicit
/// `MABOX_NVIDIA_SMI_BIN` override is configured for testing.
#[must_use]
pub fn probe_host_nvidia_gpu_capabilities() -> NvidiaGpuProbeInfo {
    let explicit_smi = env::var_os("MABOX_NVIDIA_SMI_BIN")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    #[cfg(not(target_os = "linux"))]
    let Some(smi_bin) = explicit_smi else {
        return NvidiaGpuProbeInfo::default();
    };

    #[cfg(target_os = "linux")]
    let Some(smi_bin) = explicit_smi.or_else(|| find_binary_on_path("nvidia-smi")) else {
        return NvidiaGpuProbeInfo::default();
    };

    let cc_bin = discover_cuda_checkpoint_bin();
    probe_nvidia_gpu_capabilities_with(&smi_bin, cc_bin.as_deref())
}

/// Discovers the `cuda-checkpoint` executable from `MABOX_CUDA_CHECKPOINT_BIN`,
/// standard Linux system locations, or `PATH`.
#[must_use]
pub fn discover_cuda_checkpoint_bin() -> Option<PathBuf> {
    if let Some(raw) = env::var_os("MABOX_CUDA_CHECKPOINT_BIN").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(path) = find_binary_on_path("cuda-checkpoint") {
        return Some(path);
    }
    for candidate in [
        "/usr/local/bin/cuda-checkpoint",
        "/usr/bin/cuda-checkpoint",
        "/opt/nvidia/cuda-checkpoint/cuda-checkpoint",
    ] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn verify_cuda_checkpoint_binary(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    Command::new(path)
        .arg("--help")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
        || Command::new(path)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

fn find_binary_on_path(binary_name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(binary_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Reported CUDA process checkpoint state returned by `cuda-checkpoint --get-state`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CudaProcessState {
    Running,
    Locked,
    Checkpointed,
    Failed,
}

/// Parses stdout returned by `cuda-checkpoint --get-state --pid <pid>`.
#[must_use]
pub fn parse_cuda_checkpoint_state(stdout: &str) -> Option<CudaProcessState> {
    match stdout.trim().to_ascii_lowercase().as_str() {
        "running" => Some(CudaProcessState::Running),
        "locked" => Some(CudaProcessState::Locked),
        "checkpointed" => Some(CudaProcessState::Checkpointed),
        "failed" => Some(CudaProcessState::Failed),
        _ => None,
    }
}

/// Errors returned by [`CudaCheckpointRunner`].
#[derive(Debug)]
pub enum CudaCheckpointError {
    /// Target host PID was `0` or otherwise invalid.
    InvalidPid,
    /// Spawning `cuda-checkpoint` failed at the OS level.
    Io(io::Error),
    /// `cuda-checkpoint` exited with a non-zero exit code.
    CommandFailed {
        action: &'static str,
        pid: u32,
        status: Option<i32>,
        stderr: String,
    },
    /// `--get-state` produced an unrecognized status string.
    UnexpectedStateOutput(String),
}

impl fmt::Display for CudaCheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPid => f.write_str("cuda-checkpoint target pid must be > 0"),
            Self::Io(err) => write!(f, "cuda-checkpoint I/O error: {err}"),
            Self::CommandFailed {
                action,
                pid,
                status,
                stderr,
            } => write!(
                f,
                "cuda-checkpoint action={action} pid={pid} failed status={status:?}: {stderr}"
            ),
            Self::UnexpectedStateOutput(raw) => {
                write!(f, "unexpected cuda-checkpoint --get-state output: {raw:?}")
            }
        }
    }
}

impl std::error::Error for CudaCheckpointError {}

impl From<io::Error> for CudaCheckpointError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Supported `cuda-checkpoint` CLI invocation protocol determined by NVIDIA host driver version.
///
/// Real-hardware verification (Issue #266) confirmed:
/// - NVIDIA Driver `550.x` (e.g. `550.144.03` on A10) ships a `cuda-checkpoint` binary that
///   **only** accepts `--toggle --pid <pid>` and rejects `--action` with exit code 255.
/// - NVIDIA Driver `>= 555` (e.g. `595.91.07` on L4) supports fine-grained
///   `--action lock|checkpoint|restore|unlock --pid <pid>` and `--get-state`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CudaCheckpointCliMode {
    /// Fine-grained `--action lock|checkpoint|restore|unlock` (NVIDIA driver `>= 555`).
    #[default]
    Action,
    /// Legacy `--toggle --pid <pid>` (NVIDIA driver `550.x`).
    Toggle,
}

/// Determines the expected [`CudaCheckpointCliMode`] from an NVIDIA driver version string
/// (e.g. `"550.144.03"` -> `Toggle`, `"595.91.07"` -> `Action`).
#[must_use]
pub fn cuda_checkpoint_cli_mode_for_driver(driver_version: &str) -> CudaCheckpointCliMode {
    let major = driver_version
        .trim()
        .split('.')
        .next()
        .and_then(|part| part.parse::<u32>().ok());
    match major {
        Some(550..=554) => CudaCheckpointCliMode::Toggle,
        _ => CudaCheckpointCliMode::Action,
    }
}

/// Parses `cuda-checkpoint --help` output to detect whether `--action` is supported.
#[must_use]
pub fn parse_cuda_checkpoint_cli_mode_from_help(help_output: &str) -> CudaCheckpointCliMode {
    if help_output.contains("--action") {
        CudaCheckpointCliMode::Action
    } else if help_output.contains("--toggle") {
        CudaCheckpointCliMode::Toggle
    } else {
        CudaCheckpointCliMode::Action
    }
}

/// Process runner wrapping NVIDIA's `cuda-checkpoint` CLI for live GPU VRAM
/// lock / checkpoint / restore / unlock transitions (for native Linux / L1 `crun`
/// CUDA processes where `libcuda.so.1` executes directly in the target host PID).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CudaCheckpointRunner {
    bin_path: PathBuf,
    timeout_ms: Option<u64>,
    cli_mode: CudaCheckpointCliMode,
}

impl CudaCheckpointRunner {
    /// Creates a new runner targeting `bin_path` (real `cuda-checkpoint` or a
    /// deterministic test stub binary).
    #[must_use]
    pub fn new(bin_path: impl Into<PathBuf>) -> Self {
        Self {
            bin_path: bin_path.into(),
            timeout_ms: None,
            cli_mode: CudaCheckpointCliMode::Action,
        }
    }

    /// Configures an explicit [`CudaCheckpointCliMode`] (`Action` for driver `>= 555`,
    /// `Toggle` for driver `550.x`).
    #[must_use]
    pub const fn with_cli_mode(mut self, mode: CudaCheckpointCliMode) -> Self {
        self.cli_mode = mode;
        self
    }

    /// Returns the active [`CudaCheckpointCliMode`].
    #[must_use]
    pub const fn cli_mode(&self) -> CudaCheckpointCliMode {
        self.cli_mode
    }

    /// Probes `cuda-checkpoint --help` to detect `Action` (`>= 555`) vs `Toggle` (`550.x`).
    #[must_use]
    pub fn probe_cli_mode(&self) -> CudaCheckpointCliMode {
        let Ok(output) = Command::new(&self.bin_path)
            .arg("--help")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
        else {
            return self.cli_mode;
        };
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        parse_cuda_checkpoint_cli_mode_from_help(&combined)
    }

    /// Configures an explicit `--timeout <ms>` argument for `--action lock`.
    #[must_use]
    pub const fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self
    }

    /// Returns the configured executable path.
    #[must_use]
    pub fn bin_path(&self) -> &Path {
        &self.bin_path
    }

    /// Evacuates GPU VRAM for a live native CUDA host PID using the active CLI mode:
    /// - `Action` (driver `>= 555`): `lock(pid)` followed by `checkpoint(pid)`.
    /// - `Toggle` (driver `550.x`): `toggle(pid)`.
    ///
    /// # Errors
    ///
    /// Returns [`CudaCheckpointError`] on invalid PID or CLI failure.
    pub fn evacuate_pid(&self, pid: u32) -> Result<(), CudaCheckpointError> {
        match self.cli_mode {
            CudaCheckpointCliMode::Action => {
                self.lock(pid)?;
                self.checkpoint(pid)
            }
            CudaCheckpointCliMode::Toggle => self.toggle(pid),
        }
    }

    /// Hydrates GPU VRAM for a previously evacuated native CUDA host PID using the active CLI mode:
    /// - `Action` (driver `>= 555`): `restore(pid, device_map)` followed by `unlock(pid)`.
    /// - `Toggle` (driver `550.x`): `toggle(pid)` (rejects non-empty `device_map` fail-closed).
    ///
    /// # Errors
    ///
    /// Returns [`CudaCheckpointError`] on invalid PID, unsupported `--device-map` in toggle mode,
    /// or CLI failure.
    pub fn hydrate_pid(
        &self,
        pid: u32,
        device_map: Option<&str>,
    ) -> Result<(), CudaCheckpointError> {
        match self.cli_mode {
            CudaCheckpointCliMode::Action => {
                self.restore(pid, device_map)?;
                self.unlock(pid)
            }
            CudaCheckpointCliMode::Toggle => {
                if device_map.map(str::trim).is_some_and(|s| !s.is_empty()) {
                    return Err(CudaCheckpointError::CommandFailed {
                        action: "toggle",
                        pid,
                        status: None,
                        stderr: "cuda-checkpoint --toggle (driver 550.x) does not support --device-map; upgrade host NVIDIA driver to >= 555".to_owned(),
                    });
                }
                self.toggle(pid)
            }
        }
    }

    /// Invokes `cuda-checkpoint --action lock --pid <pid>`.
    ///
    /// # Errors
    ///
    /// Returns [`CudaCheckpointError`] on invalid PID, spawn failure, or non-zero exit.
    pub fn lock(&self, pid: u32) -> Result<(), CudaCheckpointError> {
        let mut extra = Vec::new();
        if let Some(ms) = self.timeout_ms {
            extra.push("--timeout".to_owned());
            extra.push(ms.to_string());
        }
        self.run_action("lock", pid, &extra)
    }

    /// Invokes `cuda-checkpoint --action checkpoint --pid <pid>`.
    ///
    /// # Errors
    ///
    /// Returns [`CudaCheckpointError`] on invalid PID, spawn failure, or non-zero exit.
    pub fn checkpoint(&self, pid: u32) -> Result<(), CudaCheckpointError> {
        self.run_action("checkpoint", pid, &[])
    }

    /// Invokes `cuda-checkpoint --action restore --pid <pid>` with an optional
    /// `--device-map <src_uuid>=<dst_uuid>` argument for cross-GPU restores.
    ///
    /// # Errors
    ///
    /// Returns [`CudaCheckpointError`] on invalid PID, spawn failure, or non-zero exit.
    pub fn restore(&self, pid: u32, device_map: Option<&str>) -> Result<(), CudaCheckpointError> {
        let mut extra = Vec::new();
        if let Some(map) = device_map.map(str::trim).filter(|s| !s.is_empty()) {
            extra.push("--device-map".to_owned());
            extra.push(map.to_owned());
        }
        self.run_action("restore", pid, &extra)
    }

    /// Invokes `cuda-checkpoint --action unlock --pid <pid>`.
    ///
    /// # Errors
    ///
    /// Returns [`CudaCheckpointError`] on invalid PID, spawn failure, or non-zero exit.
    pub fn unlock(&self, pid: u32) -> Result<(), CudaCheckpointError> {
        self.run_action("unlock", pid, &[])
    }

    /// Invokes `cuda-checkpoint --toggle --pid <pid>`.
    ///
    /// # Errors
    ///
    /// Returns [`CudaCheckpointError`] on invalid PID, spawn failure, or non-zero exit.
    pub fn toggle(&self, pid: u32) -> Result<(), CudaCheckpointError> {
        if pid == 0 {
            return Err(CudaCheckpointError::InvalidPid);
        }
        let output = Command::new(&self.bin_path)
            .arg("--toggle")
            .arg("--pid")
            .arg(pid.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()?;
        if output.status.success() {
            Ok(())
        } else {
            Err(CudaCheckpointError::CommandFailed {
                action: "toggle",
                pid,
                status: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            })
        }
    }

    /// Invokes `cuda-checkpoint --get-state --pid <pid>` and parses the state.
    ///
    /// # Errors
    ///
    /// Returns [`CudaCheckpointError`] on invalid PID, command failure, or unknown state.
    pub fn get_state(&self, pid: u32) -> Result<CudaProcessState, CudaCheckpointError> {
        if pid == 0 {
            return Err(CudaCheckpointError::InvalidPid);
        }
        let output = Command::new(&self.bin_path)
            .arg("--get-state")
            .arg("--pid")
            .arg(pid.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()?;
        if !output.status.success() {
            return Err(CudaCheckpointError::CommandFailed {
                action: "get-state",
                pid,
                status: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            });
        }
        let raw = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        parse_cuda_checkpoint_state(&raw).ok_or(CudaCheckpointError::UnexpectedStateOutput(raw))
    }

    fn run_action(
        &self,
        action: &'static str,
        pid: u32,
        extra_args: &[String],
    ) -> Result<(), CudaCheckpointError> {
        if pid == 0 {
            return Err(CudaCheckpointError::InvalidPid);
        }
        let mut cmd = Command::new(&self.bin_path);
        cmd.arg("--action")
            .arg(action)
            .arg("--pid")
            .arg(pid.to_string());
        for arg in extra_args {
            cmd.arg(arg);
        }
        let output = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()?;
        if output.status.success() {
            Ok(())
        } else {
            Err(CudaCheckpointError::CommandFailed {
                action,
                pid,
                status: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(prefix: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = env::temp_dir().join(format!("{prefix}-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn parse_nvidia_smi_query_extracts_sm_arch_driver_and_conservative_vram() {
        let single_l4 = "8.9, 550.54.15, 23034, NVIDIA L4\n";
        let parsed = parse_nvidia_smi_query_output(single_l4).expect("parse L4");
        assert_eq!(parsed.gpu_arch, "sm_89");
        assert_eq!(parsed.driver_version, "550.54.15");
        assert_eq!(parsed.driver_major, 550);
        assert_eq!(parsed.driver_minor, 54);
        assert_eq!(parsed.gpu_vram_mib, 23_034);
        assert_eq!(parsed.gpu_model.as_deref(), Some("NVIDIA L4"));
        assert_eq!(parsed.gpu_count, 1);

        let multi_h100 = "9.0, 550.90.07, 81559 MiB, NVIDIA H100 80GB HBM3\n9.0, 550.90.07, 80000 MiB, NVIDIA H100 80GB HBM3\n";
        let parsed_multi = parse_nvidia_smi_query_output(multi_h100).expect("parse 2x H100");
        assert_eq!(parsed_multi.gpu_arch, "sm_90");
        assert_eq!(parsed_multi.gpu_vram_mib, 80_000);
        assert_eq!(parsed_multi.gpu_count, 2);

        // 3-column output (without name) also parses cleanly.
        let three_col = "8.0, 560.28.03, 40960\n";
        let parsed_a100 = parse_nvidia_smi_query_output(three_col).expect("parse A100");
        assert_eq!(parsed_a100.gpu_arch, "sm_80");
        assert_eq!(parsed_a100.gpu_vram_mib, 40_960);
        assert!(parsed_a100.gpu_model.is_none());

        // Heterogeneous GPU arch fails closed.
        let hetero = "8.9, 550.54.15, 23034, NVIDIA L4\n9.0, 550.54.15, 81559, NVIDIA H100\n";
        assert!(parse_nvidia_smi_query_output(hetero).is_err());

        // Empty or malformed input fails closed.
        assert!(parse_nvidia_smi_query_output("").is_err());
        assert!(parse_nvidia_smi_query_output("bad-row").is_err());
        assert!(parse_nvidia_smi_query_output("8.9, not-a-driver, 23034").is_err());
    }

    #[test]
    fn parse_cuda_checkpoint_state_recognizes_all_states_and_rejects_garbage() {
        assert_eq!(
            parse_cuda_checkpoint_state("running\n"),
            Some(CudaProcessState::Running)
        );
        assert_eq!(
            parse_cuda_checkpoint_state("LOCKED"),
            Some(CudaProcessState::Locked)
        );
        assert_eq!(
            parse_cuda_checkpoint_state("checkpointed"),
            Some(CudaProcessState::Checkpointed)
        );
        assert_eq!(
            parse_cuda_checkpoint_state("failed"),
            Some(CudaProcessState::Failed)
        );
        assert_eq!(parse_cuda_checkpoint_state("unknown"), None);
    }

    #[cfg(unix)]
    #[test]
    fn probe_and_runner_work_with_injectable_stub_binaries_cross_platform() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = temp_dir("mabox-cuda-probe");
        let stub_smi_550 = root.join("nvidia-smi-550.sh");
        let stub_smi_535 = root.join("nvidia-smi-535.sh");
        let stub_cc = root.join("cuda-checkpoint.sh");
        let log_file = root.join("cc.log");

        fs::write(
            &stub_smi_550,
            "#!/bin/sh\necho '8.9, 550.54.15, 24576, NVIDIA L4'\n",
        )
        .expect("write smi 550");
        fs::write(
            &stub_smi_535,
            "#!/bin/sh\necho '8.9, 535.129.03, 24576, NVIDIA L4'\n",
        )
        .expect("write smi 535");
        let cc_script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"--help\" ]; then echo 'cuda-checkpoint stub'; exit 0; fi\necho \"$*\" >> {}\nif [ \"$1\" = \"--get-state\" ]; then echo 'checkpointed'; exit 0; fi\nexit 0\n",
            log_file.display()
        );
        fs::write(&stub_cc, cc_script).expect("write stub cuda-checkpoint");
        for p in [&stub_smi_550, &stub_smi_535, &stub_cc] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).expect("chmod");
        }

        // Driver 550 + valid cuda-checkpoint -> available = true.
        let info_ok = probe_nvidia_gpu_capabilities_with(&stub_smi_550, Some(&stub_cc));
        assert!(info_ok.cuda_checkpoint_available);
        assert_eq!(info_ok.gpu_arch.as_deref(), Some("sm_89"));
        assert_eq!(info_ok.driver_major, Some(550));
        assert_eq!(info_ok.driver_minor, Some(54));
        assert_eq!(info_ok.gpu_vram_mib, 24_576);
        assert_eq!(
            info_ok.cuda_checkpoint_bin.as_deref(),
            Some(stub_cc.as_path())
        );

        // Driver 535 (< 550) -> fail closed (cuda_checkpoint_available = false).
        let info_old = probe_nvidia_gpu_capabilities_with(&stub_smi_535, Some(&stub_cc));
        assert!(!info_old.cuda_checkpoint_available);
        assert_eq!(info_old.gpu_arch.as_deref(), Some("sm_89"));
        assert_eq!(info_old.driver_major, Some(535));

        // Missing cuda-checkpoint binary -> fail closed.
        let info_no_bin = probe_nvidia_gpu_capabilities_with(&stub_smi_550, None);
        assert!(!info_no_bin.cuda_checkpoint_available);

        // Runner executes lock -> checkpoint -> get_state -> restore -> unlock in exact order.
        let runner = CudaCheckpointRunner::new(&stub_cc);
        assert!(matches!(
            runner.lock(0),
            Err(CudaCheckpointError::InvalidPid)
        ));
        runner.lock(4242).expect("lock");
        runner.checkpoint(4242).expect("checkpoint");
        assert_eq!(
            runner.get_state(4242).expect("get_state"),
            CudaProcessState::Checkpointed
        );
        runner
            .restore(4243, Some("GPU-aaa=GPU-bbb"))
            .expect("restore");
        runner.unlock(4243).expect("unlock");

        let lines: Vec<String> = fs::read_to_string(&log_file)
            .expect("read log")
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        assert_eq!(
            lines,
            vec![
                "--action lock --pid 4242",
                "--action checkpoint --pid 4242",
                "--get-state --pid 4242",
                "--action restore --pid 4243 --device-map GPU-aaa=GPU-bbb",
                "--action unlock --pid 4243",
            ]
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn cli_mode_detection_handles_550_toggle_and_555_plus_action_protocols() {
        use std::os::unix::fs::PermissionsExt as _;

        assert_eq!(
            cuda_checkpoint_cli_mode_for_driver("549.10.01"),
            CudaCheckpointCliMode::Action
        );
        assert_eq!(
            cuda_checkpoint_cli_mode_for_driver("550.0.0"),
            CudaCheckpointCliMode::Toggle
        );
        assert_eq!(
            cuda_checkpoint_cli_mode_for_driver("550.144.03"),
            CudaCheckpointCliMode::Toggle
        );
        assert_eq!(
            cuda_checkpoint_cli_mode_for_driver("554.99.01"),
            CudaCheckpointCliMode::Toggle
        );
        assert_eq!(
            cuda_checkpoint_cli_mode_for_driver("555.42.02"),
            CudaCheckpointCliMode::Action
        );
        assert_eq!(
            cuda_checkpoint_cli_mode_for_driver("595.91.07"),
            CudaCheckpointCliMode::Action
        );
        assert_eq!(
            cuda_checkpoint_cli_mode_for_driver("unknown"),
            CudaCheckpointCliMode::Action
        );

        let help_550 = "Version 550.144.03.\n    --toggle --pid <value>\n    --help\n";
        let help_595 = "Version 595.91.07.\n    --action <lock|checkpoint|restore|unlock>\n    --toggle --pid <value>\n";
        assert_eq!(
            parse_cuda_checkpoint_cli_mode_from_help(help_550),
            CudaCheckpointCliMode::Toggle
        );
        assert_eq!(
            parse_cuda_checkpoint_cli_mode_from_help(help_595),
            CudaCheckpointCliMode::Action
        );
        assert_eq!(
            parse_cuda_checkpoint_cli_mode_from_help("usage: unknown"),
            CudaCheckpointCliMode::Action
        );

        let root = temp_dir("mabox-cuda-toggle");
        let stub_550 = root.join("cuda-checkpoint-550.sh");
        let log_550 = root.join("cc550.log");
        let script_550 = format!(
            "#!/bin/sh\nif [ \"$1\" = \"--help\" ]; then printf 'Version 550.144.03\\n  --toggle --pid <value>\\n'; exit 0; fi\necho \"$*\" >> {}\nexit 0\n",
            log_550.display()
        );
        fs::write(&stub_550, script_550).expect("write 550 stub");
        fs::set_permissions(&stub_550, fs::Permissions::from_mode(0o755)).expect("chmod");

        let probe_runner = CudaCheckpointRunner::new(&stub_550);
        assert_eq!(probe_runner.cli_mode(), CudaCheckpointCliMode::Action);
        let detected = probe_runner.probe_cli_mode();
        assert_eq!(detected, CudaCheckpointCliMode::Toggle);

        let toggle_runner = probe_runner.with_cli_mode(detected);
        assert_eq!(toggle_runner.cli_mode(), CudaCheckpointCliMode::Toggle);
        toggle_runner.evacuate_pid(7777).expect("evacuate toggle");
        assert!(
            toggle_runner
                .hydrate_pid(7777, Some("GPU-a=GPU-b"))
                .is_err(),
            "toggle mode MUST reject --device-map fail-closed"
        );
        toggle_runner
            .hydrate_pid(7777, Some("   "))
            .expect("hydrate toggle blank device_map");
        toggle_runner
            .hydrate_pid(7777, None)
            .expect("hydrate toggle");

        let lines: Vec<String> = fs::read_to_string(&log_550)
            .expect("read log")
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        assert_eq!(
            lines,
            vec![
                "--toggle --pid 7777",
                "--toggle --pid 7777",
                "--toggle --pid 7777"
            ]
        );

        // Exercise Action mode (driver >= 555) evacuate_pid / hydrate_pid and probe_cli_mode fallback.
        let stub_595 = root.join("cuda-checkpoint-595.sh");
        let log_595 = root.join("cc595.log");
        let script_595 = format!(
            "#!/bin/sh\nif [ \"$1\" = \"--help\" ]; then printf 'Version 595.91.07\\n  --action <lock|checkpoint|restore|unlock>\\n'; exit 0; fi\necho \"$*\" >> {}\nexit 0\n",
            log_595.display()
        );
        fs::write(&stub_595, script_595).expect("write 595 stub");
        fs::set_permissions(&stub_595, fs::Permissions::from_mode(0o755)).expect("chmod");

        let action_runner = CudaCheckpointRunner::new(&stub_595);
        assert_eq!(
            action_runner.probe_cli_mode(),
            CudaCheckpointCliMode::Action
        );
        action_runner.evacuate_pid(8888).expect("evacuate action");
        action_runner
            .hydrate_pid(8888, Some("GPU-a=GPU-b"))
            .expect("hydrate action");
        let action_lines: Vec<String> = fs::read_to_string(&log_595)
            .expect("read 595 log")
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        assert_eq!(
            action_lines,
            vec![
                "--action lock --pid 8888",
                "--action checkpoint --pid 8888",
                "--action restore --pid 8888 --device-map GPU-a=GPU-b",
                "--action unlock --pid 8888",
            ]
        );

        let missing_runner = CudaCheckpointRunner::new(root.join("missing-cc"))
            .with_cli_mode(CudaCheckpointCliMode::Toggle);
        assert_eq!(
            missing_runner.probe_cli_mode(),
            CudaCheckpointCliMode::Toggle
        );

        let _ = fs::remove_dir_all(&root);
    }
}
