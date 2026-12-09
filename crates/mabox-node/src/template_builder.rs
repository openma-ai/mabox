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
    GoldenSnapshotRef, NetworkAction, NetworkPolicy, ResolvedParentTemplate, RestoreMode,
    SandboxPolicy, TemplateBuildStep, TemplateOciMetadata, TemplateSpec, WorkingSetRef,
};
use mabox_core::SandboxId;
use mabox_core::fsm::node::GpuCheckpointCompatSpec;
use mabox_oci::{
    BuiltOciRootfs, ErofsPackOptions, Ext4PackOptions, GUEST_INIT_PATH, OciBuildRequest,
    OciImageConfig, OciPlatform, RegistryAuth, base64_decode, build_rootfs_from_oci,
    compute_step_cache_key,
};
use mabox_storage::{
    CheckpointManifest, DEFAULT_ROOTFS_WORKING_SET_MAX_BYTES, DEFAULT_WORKING_SET_MAX_BYTES,
    Digest, LayerStore, WorkingSetProfile,
};

use crate::{CheckpointRef, ExecRequest, RuntimeControl};

const BUILD_READY_TIMEOUT: Duration = Duration::from_secs(45);
const DEFAULT_STEP_TIMEOUT_MS: u64 = 600_000;
const DEFAULT_WORKING_SET_PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// Configuration for optional post-build working-set access capture during
/// Golden Snapshot publication (Issue #92).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkingSetCaptureConfig {
    /// Maximum logical guest-memory working-set bytes captured during probe restore (default: 64 MiB).
    pub max_memory_bytes: u64,
    /// Maximum logical rootfs working-set bytes captured during probe restore (default: 16 MiB).
    pub max_rootfs_bytes: u64,
    /// Optional shell probe command executed during the probe restore window.
    /// When `None`, defaults to the template's last `ReadyCmd` (or guest-agent readiness).
    pub probe_cmd: Option<String>,
    /// Maximum duration allowed for probe restore readiness and probe command execution.
    pub probe_timeout: Duration,
}

impl Default for WorkingSetCaptureConfig {
    fn default() -> Self {
        Self {
            max_memory_bytes: DEFAULT_WORKING_SET_MAX_BYTES,
            max_rootfs_bytes: DEFAULT_ROOTFS_WORKING_SET_MAX_BYTES,
            probe_cmd: None,
            probe_timeout: DEFAULT_WORKING_SET_PROBE_TIMEOUT,
        }
    }
}

/// Summary produced after capturing, packing, and attaching working-set
/// prefetch profiles onto a Golden Snapshot checkpoint.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WorkingSetCaptureReport {
    pub memory_hot_chunks: usize,
    pub memory_hot_pages: usize,
    pub memory_packed_bytes: u64,
    pub rootfs_hot_chunks: usize,
    pub rootfs_packed_bytes: u64,
    pub working_set_ref: Option<WorkingSetRef>,
}

/// Extracts the last `ReadyCmd` command from template build steps for use as
/// the post-build working-set capture probe command.
#[must_use]
pub fn extract_probe_cmd_from_steps(steps: &[TemplateBuildStep]) -> Option<String> {
    steps.iter().rev().find_map(|step| match step {
        TemplateBuildStep::ReadyCmd { cmd, .. } if !cmd.trim().is_empty() => Some(cmd.clone()),
        _ => None,
    })
}

/// Builds a lightweight control-plane [`WorkingSetRef`] summary from a
/// [`CheckpointManifest`]'s effective memory and rootfs working-set profiles.
#[must_use]
pub fn build_working_set_ref(manifest: &CheckpointManifest) -> Option<WorkingSetRef> {
    let mem = manifest.effective_memory_working_set();
    let rootfs = manifest.effective_rootfs_working_set();
    if mem.is_none() && rootfs.is_none() {
        return None;
    }
    let reference = WorkingSetRef {
        memory_blob_digest: mem
            .and_then(WorkingSetProfile::packed_blob_digest)
            .map(|d| d.as_str().to_owned()),
        memory_blob_bytes: mem.map_or(0, WorkingSetProfile::packed_wire_bytes),
        memory_hot_chunks: mem.map_or(0, |ws| {
            u32::try_from(ws.hot_chunk_count()).unwrap_or(u32::MAX)
        }),
        rootfs_blob_digest: rootfs
            .and_then(WorkingSetProfile::packed_blob_digest)
            .map(|d| d.as_str().to_owned()),
        rootfs_blob_bytes: rootfs.map_or(0, WorkingSetProfile::packed_wire_bytes),
        rootfs_hot_chunks: rootfs.map_or(0, |ws| {
            u32::try_from(ws.hot_chunk_count()).unwrap_or(u32::MAX)
        }),
    };
    (!reference.is_empty()).then_some(reference)
}

/// Runs the post-build working-set capture probe window inside an ephemeral
/// probe-restored sandbox: waits for guest-agent responsiveness and executes an
/// optional `probe_cmd` (e.g., the template's `ReadyCmd`).
///
/// # Errors
///
/// Returns a descriptive error string if the probe sandbox fails readiness or
/// the probe command exits non-zero.
pub fn run_working_set_probe_on_runtime<R>(
    runtime: &mut R,
    sandbox_id: &SandboxId,
    probe_cmd: Option<&str>,
    oci_metadata: &TemplateOciMetadata,
    next_req_id: &mut u64,
    timeout: Duration,
    logs: &mut Vec<String>,
) -> Result<(), String>
where
    R: RuntimeControl,
    R::Error: std::fmt::Display,
{
    wait_for_build_sandbox_ready(runtime, sandbox_id, next_req_id, timeout)?;
    if let Some(cmd) = probe_cmd.map(str::trim).filter(|c| !c.is_empty()) {
        let req_id = *next_req_id;
        *next_req_id = next_req_id.saturating_add(1);
        let timeout_ms = u64::try_from(timeout.as_millis())
            .unwrap_or(15_000)
            .clamp(500, 300_000);
        let exec_req = ExecRequest {
            request_id: req_id,
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), cmd.to_owned()],
            cwd: oci_metadata.working_dir.clone(),
            env: oci_metadata.env.clone(),
            timeout_ms: Some(timeout_ms),
        };
        let res = runtime
            .exec(sandbox_id, &exec_req)
            .map_err(|err| format!("working-set probe `{cmd}` failed: {err}"))?;
        if res.exit_code != 0 {
            return Err(format!(
                "working-set probe `{cmd}` exited {}: {}",
                res.exit_code,
                String::from_utf8_lossy(&res.stderr).trim()
            ));
        }
        logs.push(format!("working-set probe `{cmd}` -> ok"));
    }
    Ok(())
}

/// Packs captured UFFD memory and/or ublk rootfs working-set traces into
/// contiguous CAS blobs, attaches them to the Golden Snapshot manifest (and
/// remote backend if configured), marks them template-protected, and returns
/// the updated manifest + [`WorkingSetCaptureReport`].
///
/// # Errors
///
/// Returns a descriptive error string if packing, SHA-256 verification, or
/// manifest publication fails.
pub fn pack_and_attach_golden_working_set(
    storage: &LayerStore,
    source_sandbox: &str,
    checkpoint_id: &str,
    memory_trace: Option<&mabox_uffd::WorkingSetTrace>,
    rootfs_trace: Option<&mabox_ublk::RootfsWorkingSetTrace>,
    max_memory_bytes: u64,
    max_rootfs_bytes: u64,
) -> Result<(CheckpointManifest, WorkingSetCaptureReport), String> {
    let mem_chunks = memory_trace.map_or(&[][..], |t| t.chunk_indices.as_slice());
    let mem_pages = memory_trace.map_or(&[][..], |t| t.page_offsets.as_slice());
    let rootfs_chunks = rootfs_trace.map_or(&[][..], |t| t.chunk_indices.as_slice());
    let rootfs_chunk_bytes = rootfs_trace.map(|t| t.chunk_bytes);

    let updated = storage
        .pack_and_attach_checkpoint_working_set(
            source_sandbox,
            checkpoint_id,
            mem_chunks,
            mem_pages,
            max_memory_bytes,
            rootfs_chunks,
            rootfs_chunk_bytes,
            max_rootfs_bytes,
        )
        .map_err(|err| format!("pack working set for {source_sandbox}/{checkpoint_id}: {err}"))?;

    let mut protected = Vec::new();
    if let Some(digest) = updated
        .effective_memory_working_set()
        .and_then(WorkingSetProfile::packed_blob_digest)
    {
        protected.push(digest.clone());
    }
    if let Some(digest) = updated
        .effective_rootfs_working_set()
        .and_then(WorkingSetProfile::packed_blob_digest)
    {
        protected.push(digest.clone());
    }
    if !protected.is_empty() {
        storage.mark_template_protected(&protected);
    }

    let mem_ws = updated.effective_memory_working_set();
    let rootfs_ws = updated.effective_rootfs_working_set();
    let report = WorkingSetCaptureReport {
        memory_hot_chunks: mem_ws.map_or(0, WorkingSetProfile::hot_chunk_count),
        memory_hot_pages: mem_ws.map_or(0, |ws| ws.hot_page_offsets.len()),
        memory_packed_bytes: mem_ws.map_or(0, WorkingSetProfile::packed_wire_bytes),
        rootfs_hot_chunks: rootfs_ws.map_or(0, WorkingSetProfile::hot_chunk_count),
        rootfs_packed_bytes: rootfs_ws.map_or(0, WorkingSetProfile::packed_wire_bytes),
        working_set_ref: build_working_set_ref(&updated),
    };
    Ok((updated, report))
}

/// Successful output produced by building a dynamic template on a worker node.
#[derive(Clone, Debug, Default)]
pub struct TemplateBuildOutcome {
    pub resolved_oci_digest: Option<String>,
    pub rootfs_digest: Option<String>,
    pub erofs_digest: Option<String>,
    pub erofs_chunk_index_digest: Option<String>,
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

/// Computes a deterministic SHA-256 build cache key for an incremental build
/// derived from `parent`, incorporating parent template identity, version,
/// materialized artifact seed, and the incremental `steps`.
#[must_use]
pub fn compute_incremental_template_cache_key(
    parent: &ResolvedParentTemplate,
    steps: &[TemplateBuildStep],
) -> String {
    let artifact_seed = parent
        .cache_key
        .as_deref()
        .or(parent.rootfs_digest.as_deref())
        .or(parent.resolved_oci_digest.as_deref())
        .or_else(|| {
            parent
                .golden_snapshot
                .as_ref()
                .map(|g| g.checkpoint_id.as_str())
        })
        .unwrap_or(parent.template_id.as_str());
    let seed = format!(
        "parent:{}:v{}:{artifact_seed}",
        parent.template_id, parent.version
    );
    compute_template_cache_key(&seed, steps)
}

/// Marks all locally-referenced CAS digests of `parent` (rootfs, EROFS, and
/// Golden Snapshot manifest blobs) as template-protected in `storage` so local
/// CAS GC cannot evict parent chunks while an incremental `CoW` build is in flight.
#[must_use]
pub fn protect_parent_template_artifacts(
    storage: &LayerStore,
    parent: &ResolvedParentTemplate,
    host_compat_class_id: Option<&str>,
) -> Vec<Digest> {
    let mut protected = Vec::new();
    if let Some(raw) = parent.rootfs_digest.as_deref()
        && let Ok(digest) = Digest::parse(raw)
    {
        protected.push(digest);
    }
    if let Some(raw) = parent.erofs_digest.as_deref()
        && let Ok(digest) = Digest::parse(raw)
    {
        protected.push(digest);
    }
    if let Some(golden) = parent.golden_snapshot_for_compat(host_compat_class_id)
        && let Ok(manifest) = storage.load_checkpoint(&golden.source_sandbox, &golden.checkpoint_id)
    {
        protected.push(manifest.base_layer.digest.clone());
        if let Some(delta) = &manifest.writable_delta
            && let Some(packed) = &delta.packed_blob
        {
            protected.push(packed.digest.clone());
        }
        if let Some(vm_state) = &manifest.vm_state {
            protected.push(vm_state.digest.clone());
        }
        if let Some(memory) = &manifest.memory {
            protected.push(memory.digest.clone());
        }
        if let Some(chunk_idx) = &manifest.memory_chunk_index {
            protected.push(chunk_idx.chunked_blob.digest.clone());
        }
    }
    if !protected.is_empty() {
        storage.mark_template_protected(&protected);
    }
    protected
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
    candidates.push(PathBuf::from("/mnt/mabox/artifacts/mabox-guest-agent"));
    candidates.push(PathBuf::from("/opt/mabox/artifacts/mabox-guest-agent"));
    candidates.push(PathBuf::from("/opt/mabox/bin/mabox-guest-agent"));
    candidates.push(PathBuf::from("/usr/local/bin/mabox-guest-agent"));
    candidates.into_iter().find(|p| p.is_file())
}

/// Returns `true` when `base_image` refers to a remote/layout OCI image rather
/// than a local filesystem path, `cas://` blob digest, or `local://` selector.
#[must_use]
pub fn is_oci_base_image(base_image: &str) -> bool {
    let trimmed = base_image.trim();
    !trimmed.is_empty()
        && !trimmed.starts_with('/')
        && !trimmed.starts_with("cas://")
        && !mabox_control::has_local_base_image_scheme(trimmed)
}

/// Resolves the host's pre-installed local rootfs artifact for `local://rootfs`
/// offline template baking, checking (in order):
/// 1. `configured_default` (e.g., `AppleVzRuntimeConfig::default_rootfs_image`),
/// 2. `MABOX_ARTIFACT_ROOTFS` environment variable,
/// 3. `~/.mabox/artifacts/rootfs.ext4`.
///
/// Fails closed if no existing regular file is found so offline baking never
/// silently falls back to remote registry pulls or an empty rootfs.
///
/// # Errors
///
/// Returns an actionable error message when no local rootfs artifact exists.
pub fn resolve_local_rootfs_artifact(configured_default: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(default_path) = configured_default
        && default_path.is_file()
    {
        return Ok(default_path.to_path_buf());
    }
    if let Some(raw) = env::var_os("MABOX_ARTIFACT_ROOTFS").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        let candidate = PathBuf::from(home).join(".mabox/artifacts/rootfs.ext4");
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(
        "local://rootfs requested, but no local rootfs artifact was found (checked configured default, MABOX_ARTIFACT_ROOTFS, and ~/.mabox/artifacts/rootfs.ext4)"
            .to_owned(),
    )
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
        ..NetworkPolicy::default()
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

/// Constructs an isolated build-time-only [`SandboxPolicy`] for an incremental
/// template `CoW` fork (`RestoreMode::Disk`): uses ONLY the child spec's
/// `build_network_allowed_hosts` (zero parent egress hosts, zero secrets, zero
/// mounts) and forces disk-only `CoW` restore so no stale parent VM memory or
/// processes leak into the incremental build sandbox (ADR-011 / Issue #123).
#[must_use]
pub fn build_isolated_incremental_build_policy_for_host(
    spec: &TemplateSpec,
    init_path: Option<String>,
    tap_networking_enabled: bool,
) -> SandboxPolicy {
    let mut policy = build_isolated_build_policy_for_host(spec, init_path, tap_networking_enabled);
    policy.restore_mode = RestoreMode::Disk;
    policy.disk_size_mib = spec.disk_size_mib;
    policy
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
        pack_erofs: false,
        erofs_options: ErofsPackOptions::default(),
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
        working_set: None,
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
            base_template_id: None,
            isolation_class: None,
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
        assert!(!is_oci_base_image(mabox_control::LOCAL_ROOTFS_BASE_IMAGE));
        assert!(!is_oci_base_image("local://unknown"));

        let tmp =
            std::env::temp_dir().join(format!("mabox-local-rootfs-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("create temp dir");
        let fake_rootfs = tmp.join("rootfs.ext4");
        std::fs::write(&fake_rootfs, b"ext4-placeholder").expect("write rootfs");
        assert_eq!(
            super::resolve_local_rootfs_artifact(Some(&fake_rootfs))
                .expect("resolve explicit default"),
            fake_rootfs
        );
        let _ = std::fs::remove_dir_all(&tmp);

        let steps = vec![TemplateBuildStep::Workdir {
            path: "/app".to_owned(),
        }];
        let k1 = compute_template_cache_key("sha256:abc", &steps);
        let k2 = compute_template_cache_key("sha256:abc", &steps);
        let k3 = compute_template_cache_key("sha256:def", &steps);
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn golden_working_set_capture_pack_attach_and_serde_backward_compat() {
        use std::fs;
        use std::sync::Arc;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        use mabox_control::{GoldenSnapshotRef, TemplateOciMetadata};
        use mabox_core::SandboxId;
        use mabox_storage::{
            ArtifactBackend, CompressedObjectStore, FilesystemObjectStore, LayerStore,
            LayerStoreConfig, ObjectArtifactBackend,
        };

        use crate::{InMemoryRuntime, InMemoryRuntimeConfig, RuntimeControl};

        // 1) Legacy GoldenSnapshotRef JSON without `working_set` deserializes cleanly.
        let legacy_json = r#"{"source_sandbox":"tmpl-py-v1","checkpoint_id":"golden-v1"}"#;
        let legacy_ref: GoldenSnapshotRef =
            serde_json::from_str(legacy_json).expect("legacy golden ref parses");
        assert_eq!(legacy_ref.working_set, None);
        let re_encoded = serde_json::to_string(&legacy_ref).expect("serialize");
        assert!(!re_encoded.contains("working_set"));

        // 2) `extract_probe_cmd_from_steps` picks the last ReadyCmd.
        let steps = vec![
            TemplateBuildStep::Run {
                cmd: "pip install fastapi".to_owned(),
                cwd: None,
                env: std::collections::BTreeMap::new(),
            },
            TemplateBuildStep::ReadyCmd {
                cmd: "curl -sf http://127.0.0.1:8000/health".to_owned(),
                timeout_ms: Some(5_000),
            },
        ];
        assert_eq!(
            super::extract_probe_cmd_from_steps(&steps).as_deref(),
            Some("curl -sf http://127.0.0.1:8000/health")
        );

        // 3) `run_working_set_probe_on_runtime` executes readiness + probe_cmd cleanly.
        let mut rt = InMemoryRuntime::new(InMemoryRuntimeConfig::default());
        let sb = SandboxId::new("probe-test").expect("id");
        let spec = mabox_core::SandboxSpec {
            image_ref: "python:3.12".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        rt.launch(&sb, &spec).expect("launch");
        let mut next_req = 1_u64;
        let mut logs = Vec::new();
        super::run_working_set_probe_on_runtime(
            &mut rt,
            &sb,
            Some("true"),
            &TemplateOciMetadata::default(),
            &mut next_req,
            Duration::from_secs(5),
            &mut logs,
        )
        .expect("probe ok");
        assert!(logs.iter().any(|l| l.contains("working-set probe `true`")));

        // 4) Pack & attach real recorded UFFD + ublk traces onto a Golden Snapshot
        //    and verify cold-node replay prefetch + GoldenSnapshotRef WorkingSetRef roundtrip.
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let root =
            std::env::temp_dir().join(format!("mabox-tmpl-ws-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&root).expect("mkdir");
        let remote =
            CompressedObjectStore::with_defaults(FilesystemObjectStore::new(root.join("remote")));
        let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(remote));

        let node1 = LayerStore::with_backend(
            root.join("node1"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_memory(true)
        .with_chunked_lazy_rootfs(true)
        .with_rootfs_chunk_min_bytes(256 * 1024);

        let mut rootfs_bytes = vec![0_u8; 2 * 1024 * 1024]; // 8 x 256 KiB
        let mut mem_bytes = vec![0_u8; 4 * 1024 * 1024]; // 16 x 256 KiB
        for c in 0..8_usize {
            rootfs_bytes[c * 256 * 1024..c * 256 * 1024 + 4096]
                .fill(u8::try_from(0x30 + c).expect("u8"));
        }
        for c in 0..16_usize {
            mem_bytes[c * 256 * 1024..c * 256 * 1024 + 4096]
                .fill(u8::try_from(0x60 + c).expect("u8"));
        }
        let base_path = root.join("base.ext4");
        let writable_path = root.join("writable.ext4");
        let vmstate_path = root.join("vmstate");
        let mem_path = root.join("mem.raw");
        fs::write(&base_path, &rootfs_bytes).expect("write base");
        fs::write(&writable_path, &rootfs_bytes).expect("write writable");
        fs::write(&vmstate_path, b"golden-vmstate").expect("write vmstate");
        fs::write(&mem_path, &mem_bytes).expect("write mem");

        let base_blob = node1.put_file(&base_path).expect("put base");
        node1
            .build_and_publish_rootfs_chunk_index(&base_blob.digest)
            .expect("publish rootfs index");
        node1
            .commit_checkpoint(
                "tmpl-py-v1",
                "golden-v1",
                &base_blob.digest,
                &writable_path,
                &vmstate_path,
                &mem_path,
            )
            .expect("commit golden checkpoint");

        let mem_trace = mabox_uffd::WorkingSetTrace {
            chunk_bytes: 256 * 1024,
            page_size: 4096,
            page_offsets: vec![13 * 256 * 1024, 5 * 256 * 1024, 15 * 256 * 1024],
            chunk_indices: vec![13, 5, 15],
            total_faults_observed: 3,
            budget_reached: false,
        };
        let rootfs_trace = mabox_ublk::RootfsWorkingSetTrace {
            chunk_bytes: 256 * 1024,
            chunk_indices: vec![6, 3],
            total_reads_observed: 2,
            budget_reached: false,
        };

        let (updated_manifest, report) = super::pack_and_attach_golden_working_set(
            &node1,
            "tmpl-py-v1",
            "golden-v1",
            Some(&mem_trace),
            Some(&rootfs_trace),
            64 * 1024 * 1024,
            16 * 1024 * 1024,
        )
        .expect("pack and attach golden working set");

        assert_eq!(report.memory_hot_chunks, 3);
        assert_eq!(report.memory_hot_pages, 3);
        assert!(report.memory_packed_bytes > 0);
        assert_eq!(report.rootfs_hot_chunks, 2);
        assert!(report.rootfs_packed_bytes > 0);

        let ws_ref = report.working_set_ref.expect("WorkingSetRef populated");
        assert_eq!(ws_ref.memory_hot_chunks, 3);
        assert_eq!(ws_ref.rootfs_hot_chunks, 2);
        assert!(ws_ref.memory_blob_digest.is_some());
        assert!(ws_ref.rootfs_blob_digest.is_some());

        let golden_ref = GoldenSnapshotRef {
            source_sandbox: "tmpl-py-v1".to_owned(),
            checkpoint_id: "golden-v1".to_owned(),
            working_set: Some(ws_ref),
        };
        let rt_json = serde_json::to_string(&golden_ref).expect("serialize golden ref");
        let parsed_ref: GoldenSnapshotRef =
            serde_json::from_str(&rt_json).expect("deserialize golden ref");
        assert_eq!(parsed_ref, golden_ref);

        // Cold Node 2 restores lazily and hits 0 demand misses on all recorded hot memory & rootfs chunks!
        let node2 = LayerStore::with_backend(
            root.join("node2"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        let prep2 = node2
            .prepare_checkpoint_for_lazy_restore("sb-cold", "tmpl-py-v1", "golden-v1", true, true)
            .expect("prepare cold restore");
        assert_eq!(
            prep2.manifest.effective_memory_working_set(),
            updated_manifest.effective_memory_working_set()
        );
        let view2 = node2
            .open_memory_snapshot_view(&prep2.manifest)
            .expect("open view2");
        assert!(view2.wait_for_prefetch_idle(Duration::from_secs(5)));
        for &ci in &[13_u64, 5, 15] {
            let mut buf = vec![0_u8; 4096];
            view2
                .read_at(ci * 256 * 1024, &mut buf)
                .expect("hot mem read");
            assert_eq!(buf, vec![u8::try_from(0x60 + ci).expect("u8"); 4096]);
        }
        assert_eq!(view2.lazy_stats().demand_range_fetches, 0);

        let lazy_rootfs2 = prep2.lazy_rootfs.expect("lazy rootfs2");
        assert!(lazy_rootfs2.wait_for_prefetch_idle(Duration::from_secs(5)));
        for &ci in &[6_u64, 3] {
            let mut buf = vec![0_u8; 4096];
            lazy_rootfs2
                .read_exact_at(ci * 256 * 1024, &mut buf)
                .expect("hot rootfs read");
            assert_eq!(buf, vec![u8::try_from(0x30 + ci).expect("u8"); 4096]);
        }
        assert_eq!(lazy_rootfs2.stats().demand_range_fetches, 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn incremental_cow_fork_shares_cas_blocks_protects_parent_and_isolates_build_policy() {
        use std::collections::BTreeMap;
        use std::fs;
        use std::io::{Seek, SeekFrom, Write};
        use std::time::{SystemTime, UNIX_EPOCH};

        use mabox_control::{
            GoldenSnapshotRef, ResolvedParentTemplate, RestoreMode, TemplateOciMetadata,
        };
        use mabox_storage::LayerStore;

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let root =
            std::env::temp_dir().join(format!("mabox-inc-cow-test-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&root).expect("mkdir");

        let store = LayerStore::new(root.join("cas"));

        // 1. Materialize a 1 MiB base rootfs image and commit parent Golden Snapshot
        //    with one 4 KiB modified block at offset 4 KiB.
        let mut base_bytes = vec![0x11_u8; 1024 * 1024];
        for (i, chunk) in base_bytes.chunks_mut(4096).enumerate() {
            chunk[0] = u8::try_from(i % 251).expect("u8");
        }
        let base_path = root.join("base.ext4");
        fs::write(&base_path, &base_bytes).expect("write base");
        let base_blob = store.put_file(&base_path).expect("put base");

        let mut parent_writable = base_bytes.clone();
        parent_writable[4096..8192].fill(0xAA);
        let parent_writable_path = root.join("parent-writable.ext4");
        let vmstate_path = root.join("vmstate");
        let mem_path = root.join("mem.raw");
        fs::write(&parent_writable_path, &parent_writable).expect("write parent writable");
        fs::write(&vmstate_path, b"parent-vmstate").expect("write vmstate");
        fs::write(&mem_path, vec![0x22_u8; 64 * 1024]).expect("write mem");

        let parent_manifest = store
            .commit_checkpoint(
                "tmpl-acme-parent-v1",
                "golden-v1",
                &base_blob.digest,
                &parent_writable_path,
                &vmstate_path,
                &mem_path,
            )
            .expect("commit parent golden");

        let parent_ref = ResolvedParentTemplate {
            template_id: "app-base".to_owned(),
            version: 1,
            resolved_oci_digest: Some("sha256:parent".to_owned()),
            rootfs_digest: Some(base_blob.digest.as_str().to_owned()),
            erofs_digest: None,
            golden_snapshot: Some(GoldenSnapshotRef {
                source_sandbox: "tmpl-acme-parent-v1".to_owned(),
                checkpoint_id: "golden-v1".to_owned(),
                working_set: None,
            }),
            golden_snapshots_by_compat: BTreeMap::new(),
            init_path: Some("/sbin/mabox-init".to_owned()),
            oci_metadata: TemplateOciMetadata {
                env: BTreeMap::from([("PARENT_ENV".to_owned(), "1".to_owned())]),
                working_dir: Some("/app".to_owned()),
                ..TemplateOciMetadata::default()
            },
            cache_key: Some("parent-cache-seed".to_owned()),
        };

        // 2. Parent GC protection pins parent base + delta + memory blobs in LayerStore.
        let protected = super::protect_parent_template_artifacts(&store, &parent_ref, None);
        assert!(protected.contains(&base_blob.digest));
        assert!(store.is_template_protected(&base_blob.digest));
        if let Some(mem) = &parent_manifest.memory {
            assert!(store.is_template_protected(&mem.digest));
        }

        // 3. CoW-fork parent Golden Snapshot via RestoreMode::Disk (`prepare_checkpoint_disk_only`),
        //    apply a small incremental 4 KiB write at offset 8 KiB, and seal derived checkpoint.
        let prepared = store
            .prepare_checkpoint_disk_only(
                "tmpl-acme-child-v1",
                "tmpl-acme-parent-v1",
                "golden-v1",
                false,
            )
            .expect("prepare disk-only cow fork");
        assert_eq!(prepared.rootfs_base.digest, base_blob.digest);
        // Verify parent's block at 4 KiB is present on the CoW fork.
        let forked_bytes = fs::read(&prepared.writable_rootfs).expect("read forked rootfs");
        assert_eq!(&forked_bytes[4096..8192], &[0xAA_u8; 4096]);

        // Apply only the incremental delta (4 KiB at offset 8 KiB).
        {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .open(&prepared.writable_rootfs)
                .expect("open writable");
            file.seek(SeekFrom::Start(8192)).expect("seek");
            file.write_all(&[0xBB_u8; 4096]).expect("write delta");
            file.sync_all().expect("sync");
        }

        let child_manifest = store
            .commit_checkpoint(
                "tmpl-acme-child-v1",
                "golden-v1",
                &prepared.rootfs_base.digest,
                &prepared.writable_rootfs,
                &vmstate_path,
                &mem_path,
            )
            .expect("commit child golden");

        // Derived template shares the exact same base_layer CAS digest and parent delta block!
        assert_eq!(
            child_manifest.base_layer.digest,
            parent_manifest.base_layer.digest
        );
        let child_delta = child_manifest
            .writable_delta
            .as_ref()
            .expect("child writable delta");
        // Only the 2 modified 4 KiB blocks (parent's + child's) differ from the 1 MiB base!
        assert!(
            child_delta.extents.len() <= 2,
            "unchanged blocks must share base_layer without duplication (got {} extents)",
            child_delta.extents.len()
        );

        // 4. Incremental build policy enforces RestoreMode::Disk and strict ADR-011 isolation.
        let child_spec = TemplateSpec {
            base_image: String::new(),
            base_template_id: Some("app-base".to_owned()),
            isolation_class: None,
            steps: vec![TemplateBuildStep::Run {
                cmd: "echo hi".to_owned(),
                cwd: None,
                env: BTreeMap::new(),
            }],
            vcpu_count: 2,
            memory_mib: 1024,
            disk_size_mib: Some(4096),
            arch: "amd64".to_owned(),
            pool: "default".to_owned(),
            build_network_allowed_hosts: vec!["files.pythonhosted.org".to_owned()],
            registry_auth_ref: Some("env://CHILD_REGISTRY_ONLY".to_owned()),
            bake_snapshot: true,
            profile: None,
            harness: None,
            auto_prewarm: false,
            prewarm_replicas: None,
            gpu_count: 0,
        };
        let inc_policy = super::build_isolated_incremental_build_policy_for_host(
            &child_spec,
            parent_ref.init_path.clone(),
            false,
        );
        assert_eq!(inc_policy.restore_mode, RestoreMode::Disk);
        assert_eq!(inc_policy.disk_size_mib, Some(4096));
        assert_eq!(inc_policy.network.default_egress, NetworkAction::Deny);
        assert_eq!(
            inc_policy.network.allowed_hosts,
            vec!["files.pythonhosted.org".to_owned()]
        );
        assert_eq!(inc_policy.secrets.len(), 0);
        assert_eq!(inc_policy.mounts.len(), 0);

        // Incremental cache key incorporates parent identity/version + steps.
        let k1 = super::compute_incremental_template_cache_key(&parent_ref, &child_spec.steps);
        let k2 = super::compute_incremental_template_cache_key(&parent_ref, &[]);
        assert_ne!(k1, k2);

        let _ = fs::remove_dir_all(&root);
    }
}
