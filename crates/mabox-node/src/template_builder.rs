//! OCI-backed template build orchestration for `mabox-node`.
//!
//! Coordinates zero-Docker / zero-`BuildKit` OCI image ingestion (via
//! [`mabox_oci`]), build-time-only isolated `SandboxPolicy` construction,
//! ordered guest build-step execution (`Run`, `Copy`, `Env`, `Workdir`,
//! `StartCmd`, `ReadyCmd`), and Golden Snapshot publication.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use mabox_control::{
    GoldenSnapshotRef, NetworkAction, NetworkPolicy, SandboxPolicy, TemplateBuildStep,
    TemplateOciMetadata, TemplateSpec,
};
use mabox_core::SandboxId;
use mabox_core::fsm::node::GpuCheckpointCompatSpec;
use mabox_oci::{
    BuiltOciRootfs, Ext4PackOptions, GUEST_INIT_PATH, OciBuildRequest, OciImageConfig, OciPlatform,
    RegistryAuth, base64_decode, build_rootfs_from_oci, compute_step_cache_key,
};

use crate::{CheckpointRef, ExecRequest, RuntimeControl};

const BUILD_READY_TIMEOUT: Duration = Duration::from_secs(45);
const DEFAULT_STEP_TIMEOUT_MS: u64 = 600_000;

/// Successful output produced by building a dynamic template on a worker node.
#[derive(Clone, Debug, Default)]
pub struct TemplateBuildOutcome {
    pub resolved_oci_digest: Option<String>,
    pub rootfs_digest: Option<String>,
    pub golden_snapshot: Option<GoldenSnapshotRef>,
    pub compat_class_id: Option<String>,
    pub golden_vcpu_count: Option<u8>,
    pub golden_memory_mib: Option<u32>,
    pub golden_tap_enabled: Option<bool>,
    pub golden_gpu_compat: Option<GpuCheckpointCompatSpec>,
    pub init_path: Option<String>,
    pub oci_metadata: TemplateOciMetadata,
    pub cache_key: Option<String>,
    pub logs: Vec<String>,
}

/// Sanitizes a tenant or template identifier for safe, collision-resistant
/// use in filesystem staging directories and ephemeral template build names.
#[must_use]
pub fn sanitize_template_path_segment(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "default".to_owned();
    }
    let mut sanitized = String::with_capacity(trimmed.len());
    let mut altered = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
            sanitized.push(ch);
        } else {
            sanitized.push('_');
            altered = true;
        }
    }
    if sanitized.is_empty() || sanitized.chars().all(|c| c == '_' || c == '-') {
        altered = true;
    }
    if altered {
        let mut hash: u32 = 0x811c_9dc5;
        for byte in trimmed.as_bytes() {
            hash ^= u32::from(*byte);
            hash = hash.wrapping_mul(0x0100_0193);
        }
        format!("{sanitized}_{hash:08x}")
    } else {
        sanitized
    }
}

/// Converts [`OciImageConfig`] into the control-plane [`TemplateOciMetadata`].
#[must_use]
pub fn oci_config_to_metadata(cfg: &OciImageConfig) -> TemplateOciMetadata {
    TemplateOciMetadata {
        env: cfg.env.clone(),
        working_dir: cfg.working_dir.clone(),
        user: cfg.user.clone(),
        entrypoint: cfg.entrypoint.clone(),
        cmd: cfg.cmd.clone(),
    }
}

/// Computes a deterministic SHA-256 build cache key over `(base_key, spec.steps)`.
#[must_use]
pub fn compute_template_cache_key(base_key: &str, steps: &[TemplateBuildStep]) -> String {
    let mut acc = base_key.to_owned();
    for step in steps {
        let payload = serde_json::to_vec(step).unwrap_or_default();
        acc = compute_step_cache_key(&acc, &payload);
    }
    acc
}

/// Resolves a static Linux `mabox-guest-agent` binary path for injection into
/// OCI-unpacked rootfs images.
#[must_use]
pub fn discover_guest_agent_bin() -> Option<PathBuf> {
    if let Some(raw) = env::var_os("MABOX_GUEST_AGENT_BIN").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(p);
        }
    }
    let mut candidates = Vec::new();
    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        let h = PathBuf::from(home);
        candidates.push(h.join(".mabox/artifacts/mabox-guest-agent"));
    }
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("mabox-guest-agent"));
    }
    candidates.push(PathBuf::from("/opt/mabox/artifacts/mabox-guest-agent"));
    candidates.push(PathBuf::from("/usr/local/bin/mabox-guest-agent"));
    candidates.into_iter().find(|p| p.is_file())
}

/// Returns `true` when `base_image` refers to a remote/layout OCI image rather
/// than a local filesystem path or `cas://` blob digest.
#[must_use]
pub fn is_oci_base_image(base_image: &str) -> bool {
    let trimmed = base_image.trim();
    !trimmed.is_empty() && !trimmed.starts_with('/') && !trimmed.starts_with("cas://")
}

/// Constructs an isolated **build-time-only** [`SandboxPolicy`] that allows
/// outbound access solely to `spec.build_network_allowed_hosts` (via built-in
/// `mabox-proxy`), with ZERO runtime secrets and ZERO host mounts.
#[must_use]
pub fn build_isolated_build_policy(
    spec: &TemplateSpec,
    init_path: Option<String>,
) -> SandboxPolicy {
    build_isolated_build_policy_for_host(spec, init_path, false)
}

/// Host-aware variant of [`build_isolated_build_policy`].
///
/// When `tap_networking_enabled` is `true`, selects [`mabox_control::NetworkMode::Tap`]
/// while preserving `default_egress = Deny` (and concurrent L7 `mabox-proxy`
/// allowlisting whenever `spec.build_network_allowed_hosts` is non-empty) so:
/// 1. the build VM passes policy enforcement via built-in `nftables` without
///    requiring `MABOX_NETWORK_HOOK`, and
/// 2. the baked Golden Snapshot attaches `virtio-net`/`eth0` (`golden_tap_enabled = true`)
///    for `<50 ms` Golden Snapshot fast-boot of TAP sandboxes.
#[must_use]
pub fn build_isolated_build_policy_for_host(
    spec: &TemplateSpec,
    init_path: Option<String>,
    tap_networking_enabled: bool,
) -> SandboxPolicy {
    let mode = if tap_networking_enabled {
        mabox_control::NetworkMode::Tap
    } else {
        mabox_control::NetworkMode::Airgapped
    };
    let network = NetworkPolicy {
        default_ingress: NetworkAction::Deny,
        default_egress: NetworkAction::Deny,
        rules: Vec::new(),
        allowed_hosts: spec.build_network_allowed_hosts.clone(),
        blocked_hosts: Vec::new(),
        allow_private_ips: false,
        mode,
    };
    SandboxPolicy {
        profile: None,
        pool: spec.pool.clone(),
        network,
        template_init_path: init_path,
        gpu_count: spec.gpu_count,
        ..SandboxPolicy::default()
    }
}

/// Pulls and unpacks an OCI base image into `work_dir` (and optionally packs
/// `rootfs.ext4`) synchronously from a blocking worker thread.
///
/// # Errors
///
/// Returns a descriptive error string on auth, pull, unpack, or `ext4` pack failure.
pub fn prepare_oci_rootfs_blocking(
    spec: &TemplateSpec,
    work_dir: &Path,
    cache_dir: Option<PathBuf>,
    pack_ext4: bool,
) -> Result<BuiltOciRootfs, String> {
    let platform = OciPlatform::linux_for_arch(&spec.arch).map_err(|e| e.to_string())?;
    let auth = match spec.registry_auth_ref.as_deref() {
        Some(secret_ref) => RegistryAuth::from_secret_ref(secret_ref).map_err(|e| e.to_string())?,
        None => RegistryAuth::Anonymous,
    };
    let ext4_options = Ext4PackOptions {
        size_mib: spec.disk_size_mib,
        ..Ext4PackOptions::default()
    };
    let req = OciBuildRequest {
        image_ref: spec.base_image.clone(),
        platform,
        auth,
        cache_dir,
        output_dir: work_dir.to_path_buf(),
        guest_agent_bin: discover_guest_agent_bin(),
        pack_ext4,
        ext4_options,
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime for OCI pull: {e}"))?;
    rt.block_on(build_rootfs_from_oci(&req))
        .map_err(|e| e.to_string())
}

/// Replaces or appends `init=<path>` on a Linux kernel `boot_args` string.
#[must_use]
pub fn apply_init_to_boot_args(boot_args: &str, init_path: &str) -> String {
    let mut tokens: Vec<String> = boot_args
        .split_whitespace()
        .filter(|tok| !tok.starts_with("init="))
        .map(ToOwned::to_owned)
        .collect();
    tokens.push(format!("init={init_path}"));
    tokens.join(" ")
}

/// Returns the default guest init path injected into OCI-built rootfs images.
#[must_use]
pub fn default_oci_init_path() -> String {
    GUEST_INIT_PATH.to_owned()
}

/// Polls `/bin/true` inside a freshly cold-booted build sandbox until the guest
/// agent responds or `timeout` elapses.
///
/// # Errors
///
/// Returns an error string if the sandbox never becomes ready.
pub fn wait_for_build_sandbox_ready<R>(
    runtime: &mut R,
    sandbox_id: &SandboxId,
    next_req_id: &mut u64,
    timeout: Duration,
) -> Result<(), String>
where
    R: RuntimeControl,
    R::Error: std::fmt::Display,
{
    let deadline = Instant::now() + timeout;
    loop {
        let req_id = *next_req_id;
        *next_req_id = next_req_id.saturating_add(1);
        let probe = ExecRequest {
            request_id: req_id,
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), "true".to_owned()],
            cwd: None,
            env: BTreeMap::new(),
            timeout_ms: Some(2_000),
        };
        let last_err = match runtime.exec(sandbox_id, &probe) {
            Ok(res) if res.exit_code == 0 => return Ok(()),
            Ok(res) => format!("readiness probe exited with {}", res.exit_code),
            Err(err) => err.to_string(),
        };
        if Instant::now() >= deadline {
            return Err(format!("build sandbox readiness timed out: {last_err}"));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Executes ordered [`TemplateBuildStep`] instructions inside a running build
/// sandbox, updating `oci_metadata` (`Env`/`Workdir`) and collecting logs.
///
/// # Errors
///
/// Returns an error string if any step fails or exits with non-zero status.
#[allow(clippy::too_many_lines)]
pub fn run_build_steps_on_runtime<R>(
    runtime: &mut R,
    sandbox_id: &SandboxId,
    steps: &[TemplateBuildStep],
    oci_metadata: &mut TemplateOciMetadata,
    next_req_id: &mut u64,
    logs: &mut Vec<String>,
) -> Result<(), String>
where
    R: RuntimeControl,
    R::Error: std::fmt::Display,
{
    let mut current_env = oci_metadata.env.clone();
    let mut current_workdir = oci_metadata.working_dir.clone();

    for (idx, step) in steps.iter().enumerate() {
        match step {
            TemplateBuildStep::Env { vars } => {
                for (k, v) in vars {
                    current_env.insert(k.clone(), v.clone());
                    oci_metadata.env.insert(k.clone(), v.clone());
                }
                logs.push(format!("step[{}]: env ({} vars)", idx + 1, vars.len()));
            }
            TemplateBuildStep::Workdir { path } => {
                current_workdir = Some(path.clone());
                oci_metadata.working_dir = Some(path.clone());
                let req_id = *next_req_id;
                *next_req_id = next_req_id.saturating_add(1);
                let mkdir_req = ExecRequest {
                    request_id: req_id,
                    program: "/bin/sh".to_owned(),
                    args: vec![
                        "-c".to_owned(),
                        "mkdir -p \"$1\"".to_owned(),
                        "--".to_owned(),
                        path.clone(),
                    ],
                    cwd: None,
                    env: current_env.clone(),
                    timeout_ms: Some(30_000),
                };
                let res = runtime
                    .exec(sandbox_id, &mkdir_req)
                    .map_err(|e| format!("workdir step failed: {e}"))?;
                if res.exit_code != 0 {
                    return Err(format!(
                        "workdir step `mkdir -p {path}` exited {}: {}",
                        res.exit_code,
                        String::from_utf8_lossy(&res.stderr).trim()
                    ));
                }
                logs.push(format!("step[{}]: workdir {path}", idx + 1));
            }
            TemplateBuildStep::Copy {
                dest,
                content_base64,
                mode,
            } => {
                // Validate base64 before sending to guest.
                let decoded = base64_decode(content_base64)
                    .map_err(|e| format!("copy step {dest} invalid base64: {e}"))?;
                let mode_octal = format!("{:o}", mode.unwrap_or(0o644) & 0o7777);
                let req_id = *next_req_id;
                *next_req_id = next_req_id.saturating_add(1);
                let script = "mkdir -p \"$(dirname \"$1\")\" && printf '%s' \"$2\" | base64 -d > \"$1\" && chmod \"$3\" \"$1\"";
                let copy_req = ExecRequest {
                    request_id: req_id,
                    program: "/bin/sh".to_owned(),
                    args: vec![
                        "-c".to_owned(),
                        script.to_owned(),
                        "--".to_owned(),
                        dest.clone(),
                        content_base64.clone(),
                        mode_octal,
                    ],
                    cwd: current_workdir.clone(),
                    env: current_env.clone(),
                    timeout_ms: Some(60_000),
                };
                let res = runtime
                    .exec(sandbox_id, &copy_req)
                    .map_err(|e| format!("copy step {dest} failed: {e}"))?;
                if res.exit_code != 0 {
                    return Err(format!(
                        "copy step {dest} exited {}: {}",
                        res.exit_code,
                        String::from_utf8_lossy(&res.stderr).trim()
                    ));
                }
                logs.push(format!(
                    "step[{}]: copy -> {dest} ({} bytes)",
                    idx + 1,
                    decoded.len()
                ));
            }
            TemplateBuildStep::Run { cmd, cwd, env } => {
                let mut merged_env = current_env.clone();
                merged_env.extend(env.iter().map(|(k, v)| (k.clone(), v.clone())));
                let req_id = *next_req_id;
                *next_req_id = next_req_id.saturating_add(1);
                let exec_req = ExecRequest {
                    request_id: req_id,
                    program: "/bin/sh".to_owned(),
                    args: vec!["-c".to_owned(), cmd.clone()],
                    cwd: cwd.clone().or_else(|| current_workdir.clone()),
                    env: merged_env,
                    timeout_ms: Some(DEFAULT_STEP_TIMEOUT_MS),
                };
                let res = runtime
                    .exec(sandbox_id, &exec_req)
                    .map_err(|e| format!("run step `{cmd}` failed: {e}"))?;
                let stdout = String::from_utf8_lossy(&res.stdout);
                let stderr = String::from_utf8_lossy(&res.stderr);
                if res.exit_code != 0 {
                    return Err(format!(
                        "run step `{cmd}` exited {}: {}",
                        res.exit_code,
                        stderr.trim()
                    ));
                }
                logs.push(format!("step[{}]: run `{cmd}` -> ok", idx + 1));
                for line in stdout.lines().take(20) {
                    if !line.trim().is_empty() {
                        logs.push(format!("  | {line}"));
                    }
                }
            }
            TemplateBuildStep::StartCmd { args, cwd } => {
                let req_id = *next_req_id;
                *next_req_id = next_req_id.saturating_add(1);
                let shell_cmd = format!(
                    "nohup {} >/tmp/mabox-start.log 2>&1 </dev/null &",
                    args.iter()
                        .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
                        .collect::<Vec<_>>()
                        .join(" ")
                );
                let exec_req = ExecRequest {
                    request_id: req_id,
                    program: "/bin/sh".to_owned(),
                    args: vec!["-c".to_owned(), shell_cmd],
                    cwd: cwd.clone().or_else(|| current_workdir.clone()),
                    env: current_env.clone(),
                    timeout_ms: Some(15_000),
                };
                let res = runtime
                    .exec(sandbox_id, &exec_req)
                    .map_err(|e| format!("start_cmd failed: {e}"))?;
                if res.exit_code != 0 {
                    return Err(format!(
                        "start_cmd exited {}: {}",
                        res.exit_code,
                        String::from_utf8_lossy(&res.stderr).trim()
                    ));
                }
                logs.push(format!("step[{}]: start_cmd {:?}", idx + 1, args));
            }
            TemplateBuildStep::ReadyCmd { cmd, timeout_ms } => {
                let deadline = Instant::now()
                    + Duration::from_millis(timeout_ms.unwrap_or(30_000).clamp(500, 300_000));
                loop {
                    let req_id = *next_req_id;
                    *next_req_id = next_req_id.saturating_add(1);
                    let exec_req = ExecRequest {
                        request_id: req_id,
                        program: "/bin/sh".to_owned(),
                        args: vec!["-c".to_owned(), cmd.clone()],
                        cwd: current_workdir.clone(),
                        env: current_env.clone(),
                        timeout_ms: Some(5_000),
                    };
                    let last_err = match runtime.exec(sandbox_id, &exec_req) {
                        Ok(res) if res.exit_code == 0 => {
                            logs.push(format!("step[{}]: ready_cmd `{cmd}` -> ready", idx + 1));
                            break;
                        }
                        Ok(res) => format!("exit {}", res.exit_code),
                        Err(err) => err.to_string(),
                    };
                    if Instant::now() >= deadline {
                        return Err(format!("ready_cmd `{cmd}` timed out: {last_err}"));
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }

    // Flush guest dirty page cache to ext4 before sealing snapshot.
    let req_id = *next_req_id;
    *next_req_id = next_req_id.saturating_add(1);
    let _ = runtime.exec(
        sandbox_id,
        &ExecRequest {
            request_id: req_id,
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), "sync".to_owned()],
            cwd: None,
            env: BTreeMap::new(),
            timeout_ms: Some(15_000),
        },
    );

    Ok(())
}

/// Captures a Golden Snapshot (including live GPU VRAM state via
/// `cuda-checkpoint` on L2 gVisor `--nvproxy` runtimes) immediately after build
/// steps and `ready_cmd` complete so subsequent Serverless GPU replicas restore
/// in seconds (#93).
///
/// # Errors
///
/// Returns an error string if pausing or checkpointing the warmed sandbox fails.
pub fn bake_golden_snapshot_on_runtime<R>(
    runtime: &mut R,
    sandbox_id: &SandboxId,
    checkpoint_id: &str,
    logs: &mut Vec<String>,
) -> Result<GoldenSnapshotRef, String>
where
    R: RuntimeControl,
    R::Error: std::fmt::Display,
{
    runtime
        .pause(sandbox_id)
        .map_err(|err| format!("golden snapshot pause failed: {err}"))?;
    let cp_ref = CheckpointRef::new(checkpoint_id.to_owned());
    if let Err(err) = runtime.snapshot(sandbox_id, &cp_ref) {
        let _ = runtime.resume(sandbox_id);
        return Err(format!("golden snapshot capture failed: {err}"));
    }
    logs.push(format!(
        "committed Golden Snapshot {}/{checkpoint_id}",
        sandbox_id.as_str()
    ));
    Ok(GoldenSnapshotRef {
        source_sandbox: sandbox_id.as_str().to_owned(),
        checkpoint_id: checkpoint_id.to_owned(),
    })
}

/// Removes a temporary build staging directory best-effort.
pub fn cleanup_staging_dir(dir: &Path) {
    let _ = fs::remove_dir_all(dir);
}

/// Default timeout waiting for build sandbox guest-agent readiness.
#[must_use]
pub const fn default_build_ready_timeout() -> Duration {
    BUILD_READY_TIMEOUT
}

#[cfg(test)]
mod tests {
    use mabox_control::{NetworkAction, TemplateBuildStep, TemplateSpec};

    use super::{
        apply_init_to_boot_args, build_isolated_build_policy, compute_template_cache_key,
        is_oci_base_image,
    };

    #[test]
    fn isolated_build_policy_airgaps_when_no_build_hosts_and_allowlists_when_present() {
        let mut spec = TemplateSpec {
            base_image: "python:3.12-slim".to_owned(),
            steps: Vec::new(),
            vcpu_count: 1,
            memory_mib: 512,
            disk_size_mib: None,
            arch: "amd64".to_owned(),
            pool: "default".to_owned(),
            build_network_allowed_hosts: Vec::new(),
            registry_auth_ref: Some("env://SHOULD_NOT_ENTER_VM".to_owned()),
            bake_snapshot: true,
            profile: None,
            harness: None,
            auto_prewarm: false,
            prewarm_replicas: None,
            gpu_count: 0,
        };
        let airgapped = build_isolated_build_policy(&spec, Some("/sbin/mabox-init".to_owned()));
        assert_eq!(airgapped.network.default_egress, NetworkAction::Deny);
        assert_eq!(airgapped.network.allowed_hosts.len(), 0);
        assert_eq!(airgapped.secrets.len(), 0);
        assert_eq!(airgapped.mounts.len(), 0);
        assert_eq!(
            airgapped.template_init_path.as_deref(),
            Some("/sbin/mabox-init")
        );

        spec.build_network_allowed_hosts = vec!["pypi.org".to_owned()];
        let allowlisted = build_isolated_build_policy(&spec, None);
        assert_eq!(allowlisted.network.default_egress, NetworkAction::Deny);
        assert_eq!(
            allowlisted.network.allowed_hosts,
            vec!["pypi.org".to_owned()]
        );
        assert_eq!(allowlisted.secrets.len(), 0);
    }

    #[test]
    fn apply_init_to_boot_args_replaces_existing_or_appends() {
        assert_eq!(
            apply_init_to_boot_args(
                "console=ttyS0 root=/dev/vda rw init=/sbin/init",
                "/sbin/mabox-init"
            ),
            "console=ttyS0 root=/dev/vda rw init=/sbin/mabox-init"
        );
        assert_eq!(
            apply_init_to_boot_args("console=ttyS0 root=/dev/vda rw", "/sbin/mabox-init"),
            "console=ttyS0 root=/dev/vda rw init=/sbin/mabox-init"
        );
    }

    #[test]
    fn oci_detection_and_deterministic_cache_keys() {
        assert!(is_oci_base_image("python:3.12-slim"));
        assert!(is_oci_base_image("ghcr.io/org/app:v1"));
        assert!(is_oci_base_image("oci-layout:///tmp/layout"));
        assert!(!is_oci_base_image("/var/lib/mabox/rootfs.ext4"));
        assert!(!is_oci_base_image(&format!("cas://{}", "a".repeat(64))));

        let steps = vec![TemplateBuildStep::Workdir {
            path: "/app".to_owned(),
        }];
        let k1 = compute_template_cache_key("sha256:abc", &steps);
        let k2 = compute_template_cache_key("sha256:abc", &steps);
        let k3 = compute_template_cache_key("sha256:def", &steps);
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
    }
}
