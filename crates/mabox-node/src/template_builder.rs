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
use mabox_core::fsm::flat_rootfs_gc::{GdsfGhostRing, compute_gdsf_priority};
use mabox_core::fsm::node::GpuCheckpointCompatSpec;
use mabox_core::fsm::template_build::find_longest_cached_prefix_index;
use mabox_oci::{
    BuiltOciRootfs, ErofsPackOptions, Ext4PackOptions, Ext4PackResult, GUEST_INIT_PATH,
    OciBuildRequest, OciImageConfig, OciLayerDescriptor, OciPlatform, OciRegistryClient, OciSource,
    PulledLayer, PulledOciManifestPlan, RegistryAuth, UnpackReport, base64_decode,
    build_rootfs_from_oci, compute_step_cache_key, default_oci_cache_dir,
    pack_oci_prefix_base_ext4,
};
use mabox_storage::{
    CheckpointManifest, DEFAULT_ROOTFS_WORKING_SET_MAX_BYTES, DEFAULT_WORKING_SET_MAX_BYTES,
    Digest, DiskDeltaRef, LayerStore, OCI_PREFIX_INDEX_SCHEMA_VERSION, OciPrefixIndexEntry,
    WorkingSetProfile,
};
use serde::{Deserialize, Serialize};

use crate::metrics::{
    TemplateCacheTier, record_template_cache_evictions, record_template_cache_ghost_hit,
    record_template_cache_lookup,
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

/// RAII guard registering locally staged template `--copy` blobs (`blob://<sha256>`)
/// for the duration of a worker template build and cleaning up temporary files on drop (Issue #288).
pub struct StagedTemplateBlobGuard {
    registered_digests: Vec<String>,
    temp_dir: Option<PathBuf>,
}

impl StagedTemplateBlobGuard {
    /// Registers one `(sha256 -> host_path)` mapping in the process-wide staged
    /// template blob map and cleans up `temp_dir` when dropped.
    #[must_use]
    pub fn new(entries: Vec<(String, PathBuf)>, temp_dir: Option<PathBuf>) -> Self {
        let mut registered_digests = Vec::with_capacity(entries.len());
        if let Ok(mut map) = staged_template_blobs().lock() {
            for (sha256, path) in entries {
                let key = sha256.trim().to_ascii_lowercase();
                map.insert(key.clone(), path);
                registered_digests.push(key);
            }
        }
        Self {
            registered_digests,
            temp_dir,
        }
    }
}

impl Drop for StagedTemplateBlobGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = staged_template_blobs().lock() {
            for key in &self.registered_digests {
                map.remove(key);
            }
        }
        if let Some(dir) = self.temp_dir.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn staged_template_blobs() -> &'static std::sync::Mutex<std::collections::HashMap<String, PathBuf>>
{
    static MAP: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, PathBuf>>> =
        std::sync::OnceLock::new();
    MAP.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Resolves a `blob://<sha256>` reference to a staged local host file path.
#[must_use]
pub fn resolve_staged_template_blob(blob_ref: &str) -> Option<PathBuf> {
    let sha = blob_ref
        .trim()
        .strip_prefix("blob://")
        .unwrap_or(blob_ref.trim())
        .to_ascii_lowercase();
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if let Ok(map) = staged_template_blobs().lock()
        && let Some(path) = map.get(&sha)
        && path.is_file()
    {
        return Some(path.clone());
    }
    if let Ok(dir) = std::env::var("MABOX_TEMPLATE_BLOBS_DIR") {
        let candidate = PathBuf::from(dir.trim()).join(&sha);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Encodes raw bytes to standard base64 (used by chunked `--copy` fallback).
fn base64_encode_chunk(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = u32::from_be_bytes([0, b0, b1, b2]);
        out.push(char::from(TABLE[((n >> 18) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 63) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((n >> 6) & 63) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(n & 63) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

/// Streams a local host file into `dest` inside `sandbox_id` using 32 KiB
/// base64 chunks so guest shell `argv` never approaches Linux `MAX_ARG_STRLEN`
/// (128 KiB, fixing `E2BIG` on files >96 KiB).
#[allow(clippy::too_many_arguments)]
fn copy_host_file_chunked_via_exec<R: RuntimeControl>(
    runtime: &mut R,
    sandbox_id: &SandboxId,
    host_src: &Path,
    dest: &str,
    mode: u32,
    current_workdir: Option<&str>,
    current_env: &BTreeMap<String, String>,
    next_req_id: &mut u64,
) -> Result<u64, String>
where
    R::Error: std::fmt::Display,
{
    use std::io::Read as _;
    const RAW_CHUNK_BYTES: usize = 32 * 1024;

    let mut file =
        fs::File::open(host_src).map_err(|e| format!("failed to open copy source: {e}"))?;
    let mut buf = vec![0_u8; RAW_CHUNK_BYTES];
    let mut total_bytes = 0_u64;
    let mut chunk_idx = 0_usize;
    let mode_octal = format!("{:o}", mode & 0o7777);

    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("failed to read copy source: {e}"))?;
        if n == 0 && chunk_idx > 0 {
            break;
        }
        let encoded = base64_encode_chunk(&buf[..n]);
        let req_id = *next_req_id;
        *next_req_id = next_req_id.saturating_add(1);
        let script = if chunk_idx == 0 {
            "mkdir -p \"$(dirname \"$1\")\" && printf '%s' \"$2\" | base64 -d > \"$1\""
        } else {
            "printf '%s' \"$2\" | base64 -d >> \"$1\""
        };
        let copy_req = ExecRequest {
            request_id: req_id,
            program: "/bin/sh".to_owned(),
            args: vec![
                "-c".to_owned(),
                script.to_owned(),
                "--".to_owned(),
                dest.to_owned(),
                encoded,
            ],
            cwd: current_workdir.map(ToOwned::to_owned),
            env: current_env.clone(),
            timeout_ms: Some(60_000),
        };
        let res = runtime
            .exec(sandbox_id, &copy_req)
            .map_err(|e| format!("copy step {dest} chunk {chunk_idx} failed: {e}"))?;
        if res.exit_code != 0 {
            return Err(format!(
                "copy step {dest} chunk {chunk_idx} exited {}: {}",
                res.exit_code,
                String::from_utf8_lossy(&res.stderr).trim()
            ));
        }
        total_bytes = total_bytes.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        chunk_idx += 1;
        if n == 0 {
            break;
        }
    }

    let req_id = *next_req_id;
    *next_req_id = next_req_id.saturating_add(1);
    let chmod_req = ExecRequest {
        request_id: req_id,
        program: "/bin/sh".to_owned(),
        args: vec![
            "-c".to_owned(),
            "chmod \"$2\" \"$1\"".to_owned(),
            "--".to_owned(),
            dest.to_owned(),
            mode_octal,
        ],
        cwd: current_workdir.map(ToOwned::to_owned),
        env: current_env.clone(),
        timeout_ms: Some(30_000),
    };
    let res = runtime
        .exec(sandbox_id, &chmod_req)
        .map_err(|e| format!("copy step {dest} chmod failed: {e}"))?;
    if res.exit_code != 0 {
        return Err(format!(
            "copy step {dest} chmod exited {}: {}",
            res.exit_code,
            String::from_utf8_lossy(&res.stderr).trim()
        ));
    }
    Ok(total_bytes)
}

/// Successful output produced by building a dynamic template on a worker node.
#[derive(Clone, Debug, Default)]
pub struct TemplateBuildOutcome {
    pub resolved_oci_digest: Option<String>,
    pub rootfs_digest: Option<String>,
    pub erofs_digest: Option<String>,
    pub erofs_chunk_index_digest: Option<String>,
    pub artifacts_by_format: BTreeMap<String, String>,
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

/// Maximum byte length of a human-readable template build sandbox name before
/// switching to a fixed-width hash digest. Keeping the sandbox ID <= 28 bytes
/// ensures derived Unix domain socket paths (`<state_dir>/sandboxes/<id>/guest.vsock_1025`)
/// stay comfortably below OS `SUN_LEN` limits (104 bytes macOS / 108 bytes Linux).
const MAX_READABLE_BAKE_SANDBOX_LEN: usize = 28;

/// Formats a deterministic, `SUN_LEN`-safe temporary sandbox ID used while
/// baking a template version's Golden Snapshot.
#[must_use]
pub fn format_template_bake_sandbox_name(tenant: &str, template_id: &str, version: u64) -> String {
    let safe_tenant = sanitize_template_path_segment(tenant);
    let safe_template = sanitize_template_path_segment(template_id);
    let readable = format!("tmpl-{safe_tenant}-{safe_template}-v{version}");
    if readable.len() <= MAX_READABLE_BAKE_SANDBOX_LEN {
        return readable;
    }
    let key = format!("{tenant}\0{template_id}");
    let digest = mabox_storage::Digest::from_bytes(key.as_bytes());
    let short_hash = &digest.as_str()[..12];
    format!("tmpl-{short_hash}-v{version}")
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
        rootfs_diff_ids: cfg.rootfs_diff_ids.clone(),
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

/// Computes the SHA-256 hex digest of the injected guest-agent binary (or
/// `"none"` when omitted/unreadable) so guest-agent upgrades cleanly invalidate
/// cached base images and template builds (ADR-024 Phase 2).
#[must_use]
pub fn compute_guest_agent_sha256(guest_agent_bin: Option<&Path>) -> String {
    let Some(path) = guest_agent_bin else {
        return "none".to_owned();
    };
    let Ok(bytes) = fs::read(path) else {
        return "none".to_owned();
    };
    compute_step_cache_key("guest-agent-bin", &bytes)
}

/// Computes the scoped base-OCI rootfs cache key (ADR-024 Phase 2):
/// - Public anonymous OCI images (`is_private_auth == false`) share a global
///   cross-tenant cache entry keyed by `resolved_oci_digest`.
/// - Private authenticated OCI images (`is_private_auth == true`) are strictly
///   scoped to `tenant` and never shared across tenants.
#[must_use]
pub fn compute_oci_base_cache_key(
    tenant: &str,
    resolved_oci_digest: &str,
    arch: &str,
    disk_size_mib: Option<u32>,
    guest_agent_sha256: &str,
    is_private_auth: bool,
) -> String {
    let scope = if is_private_auth {
        format!("tenant:{tenant}")
    } else {
        "global".to_owned()
    };
    let disk = disk_size_mib.map_or_else(|| "auto".to_owned(), |d| d.to_string());
    let payload = format!(
        "{scope}|oci|{resolved_oci_digest}|arch={arch}|disk={disk}|ga={guest_agent_sha256}"
    );
    compute_step_cache_key("oci-base-v2", payload.as_bytes())
}

/// Computes the complete tenant-scoped `full_cache_key` for zero-VM millisecond
/// build short-circuiting (ADR-024 Phase 2).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_full_template_cache_key(
    tenant: &str,
    base_seed: &str,
    spec: &TemplateSpec,
    tap_enabled: bool,
    guest_agent_sha256: &str,
    compat_class_id: &str,
) -> String {
    let steps_key = compute_template_cache_key(base_seed, &spec.steps);
    let disk = spec
        .disk_size_mib
        .map_or_else(|| "auto".to_owned(), |d| d.to_string());
    let payload = format!(
        "v2|tenant={tenant}|steps={steps_key}|arch={}|iso={}|vcpu={}|mem={}|disk={disk}|bake={}|gpu={}|tap={tap_enabled}|ga={guest_agent_sha256}|compat={compat_class_id}",
        spec.arch,
        spec.effective_isolation_class().as_str(),
        spec.vcpu_count,
        spec.memory_mib,
        spec.bake_snapshot,
        spec.gpu_count
    );
    compute_step_cache_key("full-template-v2", payload.as_bytes())
}

/// Returns `true` for build steps that mutate guest rootfs state before
/// `StartCmd`/`ReadyCmd` and are eligible for disk-only `CoW` step caching.
#[must_use]
pub const fn is_mutating_cacheable_step(step: &TemplateBuildStep) -> bool {
    matches!(
        step,
        TemplateBuildStep::Run { .. }
            | TemplateBuildStep::Copy { .. }
            | TemplateBuildStep::Workdir { .. }
    )
}

/// Computes strictly tenant-scoped cumulative step cache keys for all build
/// steps strictly BEFORE the first `StartCmd` or `ReadyCmd` (preventing live
/// runtime PIDs or daemon logs from leaking into cached disk checkpoints,
/// ADR-024 Phase 2).
///
/// Each returned tuple is `(step_idx, step_cache_key, is_mutating)`.
#[must_use]
pub fn compute_cacheable_step_keys(
    tenant: &str,
    base_seed: &str,
    steps: &[TemplateBuildStep],
    arch: &str,
    disk_size_mib: Option<u32>,
    guest_agent_sha256: &str,
) -> Vec<(usize, String, bool)> {
    let disk = disk_size_mib.map_or_else(|| "auto".to_owned(), |d| d.to_string());
    let mut acc = format!(
        "step-v2|tenant={tenant}|base={base_seed}|arch={arch}|disk={disk}|ga={guest_agent_sha256}"
    );
    let mut out = Vec::new();
    for (idx, step) in steps.iter().enumerate() {
        if matches!(
            step,
            TemplateBuildStep::StartCmd { .. } | TemplateBuildStep::ReadyCmd { .. }
        ) {
            break;
        }
        let payload = serde_json::to_vec(step).unwrap_or_default();
        acc = compute_step_cache_key(&acc, &payload);
        out.push((idx, acc.clone(), is_mutating_cacheable_step(step)));
    }
    out
}

/// Default bounded LRU capacities for [`TemplateBuildCacheIndex`].
pub const DEFAULT_MAX_CACHED_BASE_ROOTFS: usize = 128;
pub const DEFAULT_MAX_CACHED_STEP_CHECKPOINTS: usize = 512;
pub const DEFAULT_MAX_CACHED_FULL_BUILDS: usize = 256;

/// Cached pure-disk OCI `rootfs.diff_ids` prefix `Base ext4` lookup entry
/// (ADR-024 / Issue #97).
///
/// Stores ONLY immutable disk `RootfsChunkIndex` pointers (never VM memory
/// snapshots). Evicting this lookup entry via GDSF never deletes live blobs.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CachedOciPrefixEntry {
    pub prefix_key: String,
    pub diff_ids: Vec<String>,
    pub rootfs_digest: String,
    pub logical_bytes: u64,
    #[serde(default)]
    pub chain_depth: u16,
    #[serde(default)]
    pub accumulated_dead_bytes: u64,
    #[serde(default)]
    pub oci_metadata: TemplateOciMetadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub init_path: Option<String>,
    pub last_used_unix_ms: u64,
}

const DEFAULT_MAX_CACHED_OCI_PREFIXES: usize = 256;
const DEFAULT_MAX_OBSERVED_OCI_DIFF_IDS: usize = 512;

/// Cached deterministic OCI base `ext4`/`erofs` rootfs entry (ADR-024 Phase 2).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CachedBaseRootfsEntry {
    pub resolved_oci_digest: String,
    pub rootfs_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs_digest: Option<String>,
    #[serde(default)]
    pub oci_metadata: TemplateOciMetadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub init_path: Option<String>,
    pub last_used_unix_ms: u64,
}

/// Cached tenant-scoped per-step `DiskOnly` `CoW` checkpoint entry (ADR-024 Phase 2).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CachedStepCheckpointEntry {
    pub tenant: String,
    pub source_sandbox: String,
    pub checkpoint_id: String,
    pub base_rootfs_digest: String,
    #[serde(default)]
    pub oci_metadata: TemplateOciMetadata,
    pub last_used_unix_ms: u64,
}

/// Cached tenant-scoped full template build output for zero-VM short-circuiting.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CachedFullBuildEntry {
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_oci_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs_chunk_index_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_snapshot: Option<GoldenSnapshotRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compat_class_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_vcpu_count: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_memory_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_tap_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_gpu_compat: Option<GpuCheckpointCompatSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub init_path: Option<String>,
    #[serde(default)]
    pub oci_metadata: TemplateOciMetadata,
    pub cache_key: String,
    pub last_used_unix_ms: u64,
}

impl CachedFullBuildEntry {
    /// Materializes a [`TemplateBuildOutcome`] from this cached entry.
    #[must_use]
    pub fn to_outcome(&self, hit_log: String) -> TemplateBuildOutcome {
        TemplateBuildOutcome {
            resolved_oci_digest: self.resolved_oci_digest.clone(),
            rootfs_digest: self.rootfs_digest.clone(),
            erofs_digest: self.erofs_digest.clone(),
            erofs_chunk_index_digest: self.erofs_chunk_index_digest.clone(),
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot: self.golden_snapshot.clone(),
            compat_class_id: self.compat_class_id.clone(),
            golden_vcpu_count: self.golden_vcpu_count,
            golden_memory_mib: self.golden_memory_mib,
            golden_tap_enabled: self.golden_tap_enabled,
            golden_gpu_compat: self.golden_gpu_compat.clone(),
            init_path: self.init_path.clone(),
            oci_metadata: self.oci_metadata.clone(),
            cache_key: Some(self.cache_key.clone()),
            logs: vec![hit_log],
        }
    }
}

/// Per-entry **GreedyDual-Size-Frequency (`GDSF`)** cost metadata tracked inside
/// [`TemplateBuildCacheIndex`] so high-rebuild-cost, compact cache entries
/// strictly outrank cheap bulky entries during eviction.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GdsfCacheMeta {
    pub rebuild_cost_ms: u64,
    pub size_bytes: u64,
    pub hit_count: u64,
    pub priority: u64,
}

const DEFAULT_MAX_GHOST_EVICTIONS: usize = 512;

/// Persistent, **GDSF cost-aware** local build cache index covering:
/// 1. Public global & private tenant-scoped deterministic OCI base `ext4`/`erofs` images;
/// 2. Tenant-scoped per-step `DiskOnly` `CoW` checkpoints;
/// 3. Tenant-scoped full template build outcomes (`full_cache_key` 0-VM hits).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TemplateBuildCacheIndex {
    #[serde(default)]
    pub base_rootfs: BTreeMap<String, CachedBaseRootfsEntry>,
    /// Pure-disk OCI `rootfs.diff_ids` Longest Common Prefix (LCP) index (#97).
    #[serde(default)]
    pub oci_prefixes: BTreeMap<String, CachedOciPrefixEntry>,
    /// Bounded FIFO history of observed external OCI `rootfs.diff_ids`
    /// sequences powering 2-competitive online sibling prefix discovery (#97).
    #[serde(default)]
    pub observed_oci_diff_ids: Vec<Vec<String>>,
    #[serde(default)]
    pub step_checkpoints: BTreeMap<String, CachedStepCheckpointEntry>,
    #[serde(default)]
    pub full_builds: BTreeMap<String, CachedFullBuildEntry>,
    /// Monotonic GDSF inflation waterline `L` preventing stale old-hot keys from
    /// permanently pinning capacity.
    #[serde(default)]
    pub gdsf_inflation_l: u64,
    /// Optional per-key GDSF cost metadata (`rebuild_cost_ms`, `size_bytes`,
    /// `hit_count`, `priority`).
    #[serde(default)]
    pub gdsf_meta: BTreeMap<String, GdsfCacheMeta>,
    /// Bounded FIFO ghost list of recently evicted cache keys used to detect
    /// premature-eviction thrashing (`mabox_node_template_cache_ghost_hits_total`).
    #[serde(default)]
    pub ghost_evictions: Vec<String>,
}

impl TemplateBuildCacheIndex {
    /// Loads the cache index from `path` (returning an empty index when absent
    /// or corrupted so cache corruption fails open to a clean rebuild).
    #[must_use]
    pub fn load(path: &Path) -> Self {
        let Ok(raw) = fs::read(path) else {
            return Self::default();
        };
        serde_json::from_slice(&raw).unwrap_or_default()
    }

    /// Atomically persists the cache index to `path` via write + rename.
    ///
    /// # Errors
    ///
    /// Returns an error string on I/O or serialization failure.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create build cache dir: {e}"))?;
        }
        let encoded = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("encode build cache index: {e}"))?;
        let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
        fs::write(&tmp, encoded).map_err(|e| format!("write build cache index tmp: {e}"))?;
        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("rename build cache index: {e}")
        })?;
        Ok(())
    }

    /// Inserts or updates a cached OCI base rootfs entry and prunes GDSF overflow.
    pub fn put_base_rootfs(&mut self, key: String, entry: CachedBaseRootfsEntry) {
        self.put_base_rootfs_with_cost(key, entry, 1_000, 256 * 1024 * 1024);
    }

    /// Cost-aware GDSF insertion for OCI base rootfs cache entries.
    pub fn put_base_rootfs_with_cost(
        &mut self,
        key: String,
        entry: CachedBaseRootfsEntry,
        rebuild_cost_ms: u64,
        size_bytes: u64,
    ) {
        self.record_gdsf_insert(&key, rebuild_cost_ms, size_bytes);
        self.base_rootfs.insert(key, entry);
        Self::prune_gdsf_map(
            &mut self.base_rootfs,
            &mut self.gdsf_meta,
            &mut self.gdsf_inflation_l,
            &mut self.ghost_evictions,
            DEFAULT_MAX_CACHED_BASE_ROOTFS,
            |e| e.last_used_unix_ms,
        );
    }

    /// Inserts or updates a cached step `DiskOnly` checkpoint entry and prunes GDSF overflow.
    pub fn put_step_checkpoint(&mut self, key: String, entry: CachedStepCheckpointEntry) {
        self.put_step_checkpoint_with_cost(key, entry, 5_000, 16 * 1024 * 1024);
    }

    /// Cost-aware GDSF insertion for per-step `DiskOnly` `CoW` checkpoints.
    pub fn put_step_checkpoint_with_cost(
        &mut self,
        key: String,
        entry: CachedStepCheckpointEntry,
        rebuild_cost_ms: u64,
        size_bytes: u64,
    ) {
        self.record_gdsf_insert(&key, rebuild_cost_ms, size_bytes);
        self.step_checkpoints.insert(key, entry);
        Self::prune_gdsf_map(
            &mut self.step_checkpoints,
            &mut self.gdsf_meta,
            &mut self.gdsf_inflation_l,
            &mut self.ghost_evictions,
            DEFAULT_MAX_CACHED_STEP_CHECKPOINTS,
            |e| e.last_used_unix_ms,
        );
    }

    /// Inserts or updates a cached full build outcome and prunes GDSF overflow.
    pub fn put_full_build(&mut self, key: String, entry: CachedFullBuildEntry) {
        self.put_full_build_with_cost(key, entry, 5_000, 64 * 1024 * 1024);
    }

    /// Cost-aware GDSF insertion for full build outcomes.
    pub fn put_full_build_with_cost(
        &mut self,
        key: String,
        entry: CachedFullBuildEntry,
        rebuild_cost_ms: u64,
        size_bytes: u64,
    ) {
        self.record_gdsf_insert(&key, rebuild_cost_ms, size_bytes);
        self.full_builds.insert(key, entry);
        Self::prune_gdsf_map(
            &mut self.full_builds,
            &mut self.gdsf_meta,
            &mut self.gdsf_inflation_l,
            &mut self.ghost_evictions,
            DEFAULT_MAX_CACHED_FULL_BUILDS,
            |e| e.last_used_unix_ms,
        );
    }

    /// Cost-aware GDSF insertion for pure-disk OCI `diff_ids` prefix entries (#97).
    ///
    /// Evicts ONLY lookup entries exceeding `DEFAULT_MAX_CACHED_OCI_PREFIXES`
    /// (never deleting live CAS or remote blobs referenced by templates/VMs).
    pub fn put_oci_prefix_with_cost(
        &mut self,
        key: String,
        entry: CachedOciPrefixEntry,
        rebuild_cost_ms: u64,
        size_bytes: u64,
    ) {
        self.record_gdsf_insert(&key, rebuild_cost_ms, size_bytes);
        self.oci_prefixes.insert(key, entry);
        Self::prune_gdsf_map(
            &mut self.oci_prefixes,
            &mut self.gdsf_meta,
            &mut self.gdsf_inflation_l,
            &mut self.ghost_evictions,
            DEFAULT_MAX_CACHED_OCI_PREFIXES,
            |e| e.last_used_unix_ms,
        );
    }

    /// Records an observed external OCI `rootfs.diff_ids` sequence in the
    /// bounded FIFO sibling-discovery ring (`DEFAULT_MAX_OBSERVED_OCI_DIFF_IDS`) (#97).
    pub fn record_observed_oci_diff_ids(&mut self, diff_ids: Vec<String>) {
        if diff_ids.is_empty() {
            return;
        }
        if let Some(pos) = self
            .observed_oci_diff_ids
            .iter()
            .position(|existing| existing == &diff_ids)
        {
            self.observed_oci_diff_ids.remove(pos);
        }
        while self.observed_oci_diff_ids.len() >= DEFAULT_MAX_OBSERVED_OCI_DIFF_IDS {
            self.observed_oci_diff_ids.remove(0);
        }
        self.observed_oci_diff_ids.push(diff_ids);
    }

    /// Looks up a pure-disk OCI `diff_ids` prefix entry locally first and then
    /// falls back to the cluster-shared remote `OciPrefixIndexEntry` in
    /// `storage`, verifying its `RootfsChunkIndex` / CAS blob is resolvable
    /// (purging stale index entries fail-closed) (#97).
    pub fn lookup_verified_oci_prefix(
        &mut self,
        storage: &LayerStore,
        key: &str,
        now_unix_ms: u64,
    ) -> Option<CachedOciPrefixEntry> {
        let local_candidate = self.oci_prefixes.get(key).cloned();
        let entry = if let Some(candidate) = local_candidate {
            candidate
        } else if let Ok(Some(remote_entry)) = storage.fetch_oci_prefix_entry(key) {
            let hydrated = CachedOciPrefixEntry {
                prefix_key: remote_entry.prefix_key,
                diff_ids: remote_entry.diff_ids,
                rootfs_digest: remote_entry.rootfs_digest.as_str().to_owned(),
                logical_bytes: remote_entry.logical_bytes,
                chain_depth: remote_entry.chain_depth,
                accumulated_dead_bytes: remote_entry.accumulated_dead_bytes,
                oci_metadata: TemplateOciMetadata::default(),
                init_path: Some(default_oci_init_path()),
                last_used_unix_ms: now_unix_ms,
            };
            self.put_oci_prefix_with_cost(
                key.to_owned(),
                hydrated.clone(),
                5_000,
                hydrated.logical_bytes.max(4096),
            );
            hydrated
        } else {
            self.record_miss_and_ghost(TemplateCacheTier::OciBase, key);
            return None;
        };

        let Ok(digest) = Digest::parse(&entry.rootfs_digest) else {
            self.oci_prefixes.remove(key);
            self.remove_gdsf_meta_if_unreferenced(key);
            self.record_miss_and_ghost(TemplateCacheTier::OciBase, key);
            return None;
        };
        if !storage.has_resolvable_rootfs(&digest) {
            self.oci_prefixes.remove(key);
            self.remove_gdsf_meta_if_unreferenced(key);
            self.record_miss_and_ghost(TemplateCacheTier::OciBase, key);
            return None;
        }
        self.record_gdsf_hit(key);
        record_template_cache_lookup(TemplateCacheTier::OciBase, true);
        if let Some(slot) = self.oci_prefixes.get_mut(key) {
            slot.last_used_unix_ms = now_unix_ms;
            return Some(slot.clone());
        }
        Some(entry)
    }

    /// Looks up a cached OCI base rootfs entry and verifies its CAS blob or
    /// multi-blob `RootfsChunkIndex` is still resolvable in `storage`
    /// (purging stale entries fail-closed).
    pub fn lookup_verified_base(
        &mut self,
        storage: &LayerStore,
        key: &str,
        now_unix_ms: u64,
    ) -> Option<CachedBaseRootfsEntry> {
        let Some(digest_str) = self.base_rootfs.get(key).map(|e| e.rootfs_digest.clone()) else {
            self.record_miss_and_ghost(TemplateCacheTier::OciBase, key);
            return None;
        };
        let Ok(digest) = Digest::parse(&digest_str) else {
            self.base_rootfs.remove(key);
            self.remove_gdsf_meta_if_unreferenced(key);
            self.record_miss_and_ghost(TemplateCacheTier::OciBase, key);
            return None;
        };
        if !storage.has_resolvable_rootfs(&digest) {
            self.base_rootfs.remove(key);
            self.remove_gdsf_meta_if_unreferenced(key);
            self.record_miss_and_ghost(TemplateCacheTier::OciBase, key);
            return None;
        }
        self.record_gdsf_hit(key);
        record_template_cache_lookup(TemplateCacheTier::OciBase, true);
        let entry = self.base_rootfs.get_mut(key)?;
        entry.last_used_unix_ms = now_unix_ms;
        Some(entry.clone())
    }

    /// Looks up a tenant-scoped `full_cache_key` hit and verifies every
    /// referenced CAS blob / `RootfsChunkIndex` and Golden Snapshot checkpoint
    /// still exists in `storage`.
    pub fn lookup_verified_full(
        &mut self,
        storage: &LayerStore,
        tenant: &str,
        full_key: &str,
        now_unix_ms: u64,
    ) -> Option<CachedFullBuildEntry> {
        let Some(candidate) = self.full_builds.get(full_key).cloned() else {
            self.record_miss_and_ghost(TemplateCacheTier::FullBuild, full_key);
            return None;
        };
        if candidate.tenant != tenant {
            record_template_cache_lookup(TemplateCacheTier::FullBuild, false);
            return None;
        }
        if let Some(rootfs_hex) = candidate.rootfs_digest.as_deref() {
            let Ok(digest) = Digest::parse(rootfs_hex) else {
                self.full_builds.remove(full_key);
                self.remove_gdsf_meta_if_unreferenced(full_key);
                self.record_miss_and_ghost(TemplateCacheTier::FullBuild, full_key);
                return None;
            };
            if !storage.has_resolvable_rootfs(&digest) {
                self.full_builds.remove(full_key);
                self.remove_gdsf_meta_if_unreferenced(full_key);
                self.record_miss_and_ghost(TemplateCacheTier::FullBuild, full_key);
                return None;
            }
        }
        if let Some(golden) = &candidate.golden_snapshot
            && storage
                .load_checkpoint(&golden.source_sandbox, &golden.checkpoint_id)
                .is_err()
        {
            self.full_builds.remove(full_key);
            self.remove_gdsf_meta_if_unreferenced(full_key);
            self.record_miss_and_ghost(TemplateCacheTier::FullBuild, full_key);
            return None;
        }
        self.record_gdsf_hit(full_key);
        record_template_cache_lookup(TemplateCacheTier::FullBuild, true);
        let entry = self.full_builds.get_mut(full_key)?;
        entry.last_used_unix_ms = now_unix_ms;
        Some(entry.clone())
    }

    /// Finds the deepest verified cached mutating step prefix for `tenant`
    /// using the pure Sans-I/O [`find_longest_cached_prefix_index`] selector.
    ///
    /// Returns `(step_idx, CachedStepCheckpointEntry)` when a verified
    /// `DiskOnly` checkpoint exists in `storage`.
    pub fn find_longest_verified_step_prefix(
        &mut self,
        storage: &LayerStore,
        tenant: &str,
        cacheable_steps: &[(usize, String, bool)],
        now_unix_ms: u64,
    ) -> Option<(usize, CachedStepCheckpointEntry)> {
        if cacheable_steps.is_empty() {
            return None;
        }
        let keys: Vec<String> = cacheable_steps
            .iter()
            .map(|(_, key, _)| key.clone())
            .collect();
        let mut stale_keys = Vec::new();
        let hit_pos = find_longest_cached_prefix_index(&keys, |key| {
            let Some((_, _, is_mutating)) = cacheable_steps.iter().find(|(_, k, _)| k == key)
            else {
                return false;
            };
            if !*is_mutating {
                return false;
            }
            let Some(entry) = self.step_checkpoints.get(key) else {
                return false;
            };
            if entry.tenant != tenant {
                return false;
            }
            if storage
                .load_checkpoint(&entry.source_sandbox, &entry.checkpoint_id)
                .is_ok()
            {
                true
            } else {
                stale_keys.push(key.to_owned());
                false
            }
        });
        for stale in stale_keys {
            self.step_checkpoints.remove(&stale);
            self.remove_gdsf_meta_if_unreferenced(&stale);
        }
        let Some(pos) = hit_pos else {
            if let Some((_, last_key, _)) = cacheable_steps.last() {
                self.record_miss_and_ghost(TemplateCacheTier::StepPrefix, last_key);
            } else {
                record_template_cache_lookup(TemplateCacheTier::StepPrefix, false);
            }
            return None;
        };
        let (step_idx, ref key, _) = cacheable_steps[pos];
        self.record_gdsf_hit(key);
        record_template_cache_lookup(TemplateCacheTier::StepPrefix, true);
        let entry = self.step_checkpoints.get_mut(key)?;
        entry.last_used_unix_ms = now_unix_ms;
        Some((step_idx, entry.clone()))
    }

    fn record_gdsf_insert(&mut self, key: &str, rebuild_cost_ms: u64, size_bytes: u64) {
        let prev_hits = self
            .gdsf_meta
            .get(key)
            .map_or(0, |m| m.hit_count)
            .saturating_add(1);
        let priority = compute_gdsf_priority(
            self.gdsf_inflation_l,
            rebuild_cost_ms,
            prev_hits,
            size_bytes,
        );
        self.gdsf_meta.insert(
            key.to_owned(),
            GdsfCacheMeta {
                rebuild_cost_ms,
                size_bytes,
                hit_count: prev_hits,
                priority,
            },
        );
    }

    fn record_gdsf_hit(&mut self, key: &str) {
        let entry = self
            .gdsf_meta
            .entry(key.to_owned())
            .or_insert(GdsfCacheMeta {
                rebuild_cost_ms: 1_000,
                size_bytes: 16 * 1024 * 1024,
                hit_count: 0,
                priority: 0,
            });
        entry.hit_count = entry.hit_count.saturating_add(1);
        entry.priority = compute_gdsf_priority(
            self.gdsf_inflation_l,
            entry.rebuild_cost_ms,
            entry.hit_count,
            entry.size_bytes,
        );
    }

    fn record_miss_and_ghost(&mut self, tier: TemplateCacheTier, key: &str) {
        record_template_cache_lookup(tier, false);
        let mut ring = GdsfGhostRing::new(DEFAULT_MAX_GHOST_EVICTIONS);
        for evicted in self.ghost_evictions.drain(..) {
            ring.record_eviction(evicted);
        }
        if ring.take_ghost_hit(key) {
            record_template_cache_ghost_hit();
        }
        self.ghost_evictions = ring.into_vec();
    }

    fn remove_gdsf_meta_if_unreferenced(&mut self, key: &str) {
        if !self.base_rootfs.contains_key(key)
            && !self.oci_prefixes.contains_key(key)
            && !self.step_checkpoints.contains_key(key)
            && !self.full_builds.contains_key(key)
        {
            self.gdsf_meta.remove(key);
        }
    }

    /// Evicts entries exceeding `max_entries` strictly in ascending
    /// **GreedyDual-Size-Frequency (`GDSF`)** priority order, advancing
    /// `gdsf_inflation_l` and recording evicted keys in `ghost_evictions`.
    pub fn prune_gdsf<V, F>(&mut self, map: &mut BTreeMap<String, V>, max_entries: usize, ts_fn: F)
    where
        F: Fn(&V) -> u64,
    {
        Self::prune_gdsf_map(
            map,
            &mut self.gdsf_meta,
            &mut self.gdsf_inflation_l,
            &mut self.ghost_evictions,
            max_entries,
            ts_fn,
        );
    }

    fn prune_gdsf_map<V, F>(
        map: &mut BTreeMap<String, V>,
        gdsf_meta: &mut BTreeMap<String, GdsfCacheMeta>,
        gdsf_inflation_l: &mut u64,
        ghost_evictions: &mut Vec<String>,
        max_entries: usize,
        ts_fn: F,
    ) where
        F: Fn(&V) -> u64,
    {
        if map.len() <= max_entries {
            return;
        }
        let mut items: Vec<(String, u64, u64)> = map
            .iter()
            .map(|(k, v)| {
                let prio = gdsf_meta.get(k).map_or(0, |m| m.priority);
                (k.clone(), prio, ts_fn(v))
            })
            .collect();
        items.sort_by_key(|(_, prio, ts)| (*prio, *ts));
        let drop_count = map.len() - max_entries;
        let mut evicted_count = 0_u64;
        for (key, prio, _) in items.into_iter().take(drop_count) {
            map.remove(&key);
            gdsf_meta.remove(&key);
            if prio > *gdsf_inflation_l {
                *gdsf_inflation_l = prio;
            }
            if let Some(pos) = ghost_evictions.iter().position(|k| k == &key) {
                ghost_evictions.remove(pos);
            }
            while ghost_evictions.len() >= DEFAULT_MAX_GHOST_EVICTIONS {
                ghost_evictions.remove(0);
            }
            ghost_evictions.push(key);
            evicted_count += 1;
        }
        record_template_cache_evictions(evicted_count);
    }
}

/// Optional per-step disk-only cache recording context passed to
/// [`run_build_steps_with_step_cache_on_runtime`].
pub struct StepCacheRecorder<'a> {
    pub tenant: &'a str,
    pub base_rootfs_digest: &'a str,
    pub cacheable_steps: &'a [(usize, String, bool)],
    pub storage: &'a LayerStore,
    pub cache: &'a mut TemplateBuildCacheIndex,
    pub now_unix_ms: u64,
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
        protected.extend(storage.referenced_rootfs_blob_digests(&digest));
    }
    if let Some(raw) = parent.erofs_digest.as_deref()
        && let Ok(digest) = Digest::parse(raw)
    {
        protected.push(digest);
    }
    if let Some(golden) = parent.golden_snapshot_for_compat(host_compat_class_id)
        && let Ok(manifest) = storage.load_checkpoint(&golden.source_sandbox, &golden.checkpoint_id)
    {
        protected.extend(storage.referenced_rootfs_blob_digests(&manifest.base_layer.digest));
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

/// Constructs a strictly **airgapped** build-time [`SandboxPolicy`] used when
/// unpacking untrusted OCI suffix layers inside an isolated ephemeral build VM
/// (`INV-S29`, Issue #97): `NetworkMode::Airgapped` (zero `virtio-net` NIC,
/// zero `mabox-proxy`), empty `allowed_hosts`, zero secrets, zero host mounts.
#[must_use]
pub fn build_airgapped_oci_suffix_policy(
    spec: &TemplateSpec,
    init_path: Option<String>,
) -> SandboxPolicy {
    // `SandboxPolicy::default()` already enforces `NetworkPolicy::default()`
    // (`NetworkMode::Airgapped`, zero `virtio-net` NIC, zero `mabox-proxy`),
    // zero secrets, and zero host mounts.
    SandboxPolicy {
        pool: spec.pool.clone(),
        template_init_path: init_path,
        ..SandboxPolicy::default()
    }
}

/// Computes the deterministic content-addressed logical [`Digest`] for a
/// derived multi-blob flat [`mabox_storage::RootfsChunkIndex`] produced by
/// applying `delta` on top of `parent_rootfs_digest` (#97).
#[must_use]
pub fn compute_derived_flat_rootfs_digest(
    parent_rootfs_digest: &Digest,
    delta: &DiskDeltaRef,
    target_diff_ids: &[String],
) -> Digest {
    let delta_seed = delta
        .packed_blob
        .as_ref()
        .map_or("empty", |b| b.digest.as_str());
    let mut payload = format!(
        "mabox-oci-flat-rootfs-v1\0parent={}\0delta={delta_seed}\0logical={}\0extents={}",
        parent_rootfs_digest.as_str(),
        delta.logical_bytes,
        delta.extents.len()
    );
    for id in target_diff_ids {
        payload.push('\0');
        payload.push_str(id);
    }
    Digest::from_bytes(payload.as_bytes())
}

/// Builds a cluster-shared [`OciPrefixIndexEntry`] from a cached prefix entry (#97).
#[must_use]
pub fn to_remote_oci_prefix_entry(entry: &CachedOciPrefixEntry) -> Option<OciPrefixIndexEntry> {
    let digest = Digest::parse(&entry.rootfs_digest).ok()?;
    Some(OciPrefixIndexEntry {
        schema_version: OCI_PREFIX_INDEX_SCHEMA_VERSION,
        prefix_key: entry.prefix_key.clone(),
        diff_ids: entry.diff_ids.clone(),
        rootfs_digest: digest,
        logical_bytes: entry.logical_bytes,
        chain_depth: entry.chain_depth,
        accumulated_dead_bytes: entry.accumulated_dead_bytes,
        updated_unix_ms: entry.last_used_unix_ms,
    })
}

fn resolve_oci_source_and_auth(
    spec: &TemplateSpec,
) -> Result<(OciSource, OciPlatform, RegistryAuth), String> {
    let source = OciSource::parse(&spec.base_image).map_err(|e| e.to_string())?;
    let platform = OciPlatform::linux_for_arch(&spec.arch).map_err(|e| e.to_string())?;
    let auth = match spec.registry_auth_ref.as_deref() {
        Some(secret_ref) => RegistryAuth::from_secret_ref(secret_ref).map_err(|e| e.to_string())?,
        None => match &source {
            OciSource::Registry(img) => {
                RegistryAuth::from_docker_config(&img.registry).unwrap_or(RegistryAuth::Anonymous)
            }
            OciSource::LocalLayout { .. } => RegistryAuth::Anonymous,
        },
    };
    Ok((source, platform, auth))
}

/// Resolves an OCI image's platform manifest and `config.json` (including
/// `rootfs.diff_ids` and layer descriptors) synchronously WITHOUT downloading
/// layer blobs yet (#97).
///
/// # Errors
///
/// Returns an error string on reference, auth, registry, or platform failure.
pub fn resolve_oci_image_plan_blocking(
    spec: &TemplateSpec,
    cache_dir: Option<PathBuf>,
) -> Result<PulledOciManifestPlan, String> {
    let (source, platform, auth) = resolve_oci_source_and_auth(spec)?;
    let effective_cache_dir = cache_dir.unwrap_or_else(default_oci_cache_dir);
    let client = OciRegistryClient::new(effective_cache_dir).map_err(|e| e.to_string())?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime for OCI plan: {e}"))?;
    rt.block_on(client.resolve_image_plan(&source, &platform, &auth))
        .map_err(|e| e.to_string())
}

/// Downloads/verifies ONLY the specified OCI layer descriptors synchronously (#97).
///
/// # Errors
///
/// Returns an error string on download or SHA-256 verification failure.
pub fn pull_oci_layer_descriptors_blocking(
    spec: &TemplateSpec,
    descriptors: &[OciLayerDescriptor],
    cache_dir: Option<PathBuf>,
) -> Result<Vec<PulledLayer>, String> {
    let (source, _platform, auth) = resolve_oci_source_and_auth(spec)?;
    let effective_cache_dir = cache_dir.unwrap_or_else(default_oci_cache_dir);
    let client = OciRegistryClient::new(effective_cache_dir).map_err(|e| e.to_string())?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime for OCI layer pull: {e}"))?;
    rt.block_on(client.pull_layer_descriptors(&source, &auth, descriptors))
        .map_err(|e| e.to_string())
}

/// Computes [`Ext4PackOptions`] for a shared OCI prefix `Base ext4` (#97).
///
/// When `spec.disk_size_mib` is omitted, reserves `2048 MiB` of sparse virtual
/// headroom so arbitrary suffix layers fit cleanly without hitting `-ENOSPC`;
/// all-zero ext4 blocks cost 0 wire/OSS bytes in `RootfsChunkIndex`.
#[must_use]
pub fn oci_prefix_ext4_pack_options(spec: &TemplateSpec) -> Ext4PackOptions {
    let mut ext4_options = Ext4PackOptions {
        size_mib: spec.disk_size_mib,
        ..Ext4PackOptions::default()
    };
    if ext4_options.size_mib.is_none() {
        ext4_options.headroom_mib = ext4_options.headroom_mib.max(2048);
    }
    ext4_options
}

/// Packs a deterministic pure-disk `Base ext4` from `prefix_layers` (`0..k`)
/// with `mabox-guest-agent` injected (#97).
///
/// # Errors
///
/// Returns an error string on unpack, runtime injection, or `mke2fs` failure.
pub fn pack_oci_prefix_base_ext4_blocking(
    prefix_layers: &[PulledLayer],
    config: &OciImageConfig,
    work_dir: &Path,
    spec: &TemplateSpec,
) -> Result<(UnpackReport, Ext4PackResult, String), String> {
    let guest_agent_bin = discover_guest_agent_bin();
    let ext4_options = oci_prefix_ext4_pack_options(spec);
    pack_oci_prefix_base_ext4(
        prefix_layers,
        config,
        guest_agent_bin.as_deref(),
        work_dir,
        &ext4_options,
    )
    .map_err(|e| e.to_string())
}

/// Resolves an OCI base image's canonical manifest digest (`sha256:...`)
/// without unpacking layers or running `mke2fs` (ADR-024 Phase 2), enabling
/// sub-millisecond `TemplateBuildCacheIndex` base and `full_cache_key` hits
/// for `oci-layout://` and tagged OCI images.
#[must_use]
pub fn resolve_oci_manifest_digest_blocking(
    spec: &TemplateSpec,
    cache_dir: Option<PathBuf>,
) -> Option<String> {
    let source = OciSource::parse(&spec.base_image).ok()?;
    let platform = OciPlatform::linux_for_arch(&spec.arch).ok()?;
    let auth = match spec.registry_auth_ref.as_deref() {
        Some(secret_ref) => RegistryAuth::from_secret_ref(secret_ref).ok()?,
        None => match &source {
            OciSource::Registry(img) => {
                RegistryAuth::from_docker_config(&img.registry).unwrap_or(RegistryAuth::Anonymous)
            }
            OciSource::LocalLayout { .. } => RegistryAuth::Anonymous,
        },
    };
    let effective_cache_dir = cache_dir.unwrap_or_else(default_oci_cache_dir);
    let client = OciRegistryClient::new(effective_cache_dir).ok()?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    rt.block_on(client.resolve_manifest_digest(&source, &platform, &auth))
        .ok()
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
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Executes ordered [`TemplateBuildStep`] instructions inside a running build
/// sandbox, updating `oci_metadata` (`Env`/`Workdir`) and collecting logs.
///
/// # Errors
///
/// Returns an error string if any step fails or exits with non-zero status.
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
    run_build_steps_with_step_cache_on_runtime(
        runtime,
        sandbox_id,
        steps,
        0,
        oci_metadata,
        next_req_id,
        logs,
        None,
    )
}

/// Executes `steps[start_step_idx..]` inside a running build sandbox, updating
/// `oci_metadata` and optionally persisting per-step `DiskOnly` `CoW` checkpoints
/// into `recorder` via zero-pause [`RuntimeControl::live_disk_snapshot`]
/// (ADR-024 Phase 2).
///
/// Pure metadata `Env` steps skip checkpointing, and steps at or after the
/// first `StartCmd`/`ReadyCmd` are never persisted into step cache.
///
/// # Errors
///
/// Returns an error string if any step fails or exits with non-zero status.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn run_build_steps_with_step_cache_on_runtime<R>(
    runtime: &mut R,
    sandbox_id: &SandboxId,
    steps: &[TemplateBuildStep],
    start_step_idx: usize,
    oci_metadata: &mut TemplateOciMetadata,
    next_req_id: &mut u64,
    logs: &mut Vec<String>,
    mut recorder: Option<StepCacheRecorder<'_>>,
) -> Result<(), String>
where
    R: RuntimeControl,
    R::Error: std::fmt::Display,
{
    let mut current_env = oci_metadata.env.clone();
    let mut current_workdir = oci_metadata.working_dir.clone();

    for (idx, step) in steps.iter().enumerate().skip(start_step_idx) {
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
                content_blob_ref,
                mode,
            } => {
                let mode_val = mode.unwrap_or(0o644) & 0o7777;
                // Stage either a referenced uploaded blob (`blob://<sha256>`)
                // or inline decoded bytes onto a host file so runtimes can use
                // direct `docker cp` / confined rootfs copy (or chunked 32 KiB
                // fallback without ever hitting Linux `MAX_ARG_STRLEN` `E2BIG`).
                let mut ephemeral_tmp: Option<PathBuf> = None;
                let host_src = if let Some(blob_ref) = content_blob_ref.as_deref() {
                    resolve_staged_template_blob(blob_ref).ok_or_else(|| {
                        format!(
                            "copy step {dest}: uploaded blob {blob_ref} is not staged on worker"
                        )
                    })?
                } else {
                    let decoded = base64_decode(content_base64)
                        .map_err(|e| format!("copy step {dest} invalid base64: {e}"))?;
                    let tmp = std::env::temp_dir().join(format!(
                        "mabox-copy-step-{}-{}-{idx}.bin",
                        std::process::id(),
                        *next_req_id
                    ));
                    fs::write(&tmp, &decoded)
                        .map_err(|e| format!("copy step {dest} failed staging temp file: {e}"))?;
                    ephemeral_tmp = Some(tmp.clone());
                    tmp
                };

                let copy_outcome = match runtime
                    .copy_host_file_into_sandbox(sandbox_id, &host_src, dest, mode_val)
                {
                    Ok(Some(bytes)) => Ok(bytes),
                    Ok(None) => copy_host_file_chunked_via_exec(
                        runtime,
                        sandbox_id,
                        &host_src,
                        dest,
                        mode_val,
                        current_workdir.as_deref(),
                        &current_env,
                        next_req_id,
                    ),
                    Err(e) => Err(format!("copy step {dest} failed: {e}")),
                };
                if let Some(tmp) = ephemeral_tmp {
                    let _ = fs::remove_file(tmp);
                }
                let copied_bytes = copy_outcome?;
                logs.push(format!(
                    "step[{}]: copy -> {dest} ({copied_bytes} bytes)",
                    idx + 1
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

        // Capture a zero-pause disk-only CoW step checkpoint after every
        // mutating pre-StartCmd step so future builds sharing this prefix can
        // fork directly via `RestoreMode::Disk` (ADR-024 Phase 2).
        if let Some(rec) = recorder.as_mut()
            && let Some((_, step_key, true)) = rec
                .cacheable_steps
                .iter()
                .find(|(s_idx, _, _)| *s_idx == idx)
        {
            let sync_req_id = *next_req_id;
            *next_req_id = next_req_id.saturating_add(1);
            let _ = runtime.exec(
                sandbox_id,
                &ExecRequest {
                    request_id: sync_req_id,
                    program: "/bin/sh".to_owned(),
                    args: vec!["-c".to_owned(), "sync".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(15_000),
                },
            );
            let short_hash: String = step_key.chars().take(16).collect();
            let cp_id = format!("step-{}-{short_hash}", idx + 1);
            let mut cp_ref = CheckpointRef::new(cp_id.clone());
            cp_ref.local_only = true;
            let mut cp_meta = BTreeMap::new();
            cp_meta.insert("mabox.step_cache_key".to_owned(), step_key.clone());
            cp_meta.insert("mabox.step_index".to_owned(), idx.to_string());
            match runtime.live_disk_snapshot(sandbox_id, &cp_ref, &cp_meta) {
                Ok(()) => {
                    if let Ok(manifest) = rec.storage.load_checkpoint(sandbox_id.as_str(), &cp_id) {
                        let mut protect = vec![manifest.base_layer.digest.clone()];
                        if let Some(delta) = &manifest.writable_delta
                            && let Some(packed) = &delta.packed_blob
                        {
                            protect.push(packed.digest.clone());
                        }
                        rec.storage.mark_template_protected(&protect);
                    }
                    rec.cache.put_step_checkpoint(
                        step_key.clone(),
                        CachedStepCheckpointEntry {
                            tenant: rec.tenant.to_owned(),
                            source_sandbox: sandbox_id.as_str().to_owned(),
                            checkpoint_id: cp_id.clone(),
                            base_rootfs_digest: rec.base_rootfs_digest.to_owned(),
                            oci_metadata: oci_metadata.clone(),
                            last_used_unix_ms: rec.now_unix_ms,
                        },
                    );
                    logs.push(format!(
                        "step[{}]: cached disk-only CoW checkpoint {}/{cp_id}",
                        idx + 1,
                        sandbox_id.as_str()
                    ));
                }
                Err(err) => {
                    logs.push(format!(
                        "step[{}]: warning: step checkpoint cache skipped ({err})",
                        idx + 1
                    ));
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
            dockerfile: None,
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
            artifacts_by_format: BTreeMap::new(),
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
            dockerfile: None,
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

    #[test]
    #[allow(clippy::too_many_lines)]
    fn phase2_build_cache_index_scopes_public_vs_private_oci_and_forks_longest_step_prefix() {
        use std::collections::BTreeMap;
        use std::fs;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        use mabox_control::{TemplateBuildStep, TemplateOciMetadata, TemplateSpec};
        use mabox_core::SandboxId;
        use mabox_storage::LayerStore;

        use crate::{InMemoryRuntime, InMemoryRuntimeConfig, RuntimeControl};

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let root =
            std::env::temp_dir().join(format!("mabox-phase2-cache-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&root).expect("mkdir");
        let store = LayerStore::new(root.join("cas"));
        let base_path = root.join("base.ext4");
        fs::write(&base_path, vec![0x55_u8; 256 * 1024]).expect("write base");
        let base_blob = store.put_file(&base_path).expect("put base");

        let cache_path = root.join("cache/index.json");
        let mut cache = super::TemplateBuildCacheIndex::default();

        // 1. Public anonymous OCI base key is shared globally across tenants;
        //    private registry_auth_ref base key is strictly tenant-scoped!
        let pub_key_a = super::compute_oci_base_cache_key(
            "tenant-a",
            "sha256:python312",
            "amd64",
            None,
            "ga-v1",
            false,
        );
        let pub_key_b = super::compute_oci_base_cache_key(
            "tenant-b",
            "sha256:python312",
            "amd64",
            None,
            "ga-v1",
            false,
        );
        assert_eq!(pub_key_a, pub_key_b);
        let priv_key_a = super::compute_oci_base_cache_key(
            "tenant-a",
            "sha256:private-app",
            "amd64",
            None,
            "ga-v1",
            true,
        );
        let priv_key_b = super::compute_oci_base_cache_key(
            "tenant-b",
            "sha256:private-app",
            "amd64",
            None,
            "ga-v1",
            true,
        );
        assert_ne!(priv_key_a, priv_key_b);

        cache.put_base_rootfs(
            pub_key_a,
            super::CachedBaseRootfsEntry {
                resolved_oci_digest: "sha256:python312".to_owned(),
                rootfs_digest: base_blob.digest.as_str().to_owned(),
                erofs_digest: None,
                oci_metadata: TemplateOciMetadata::default(),
                init_path: Some("/sbin/mabox-init".to_owned()),
                last_used_unix_ms: 100,
            },
        );
        // Tenant B hits Tenant A's public anonymous base rootfs!
        let hit_pub_b = cache
            .lookup_verified_base(&store, &pub_key_b, 200)
            .expect("tenant-b hits global public OCI base");
        assert_eq!(hit_pub_b.rootfs_digest, base_blob.digest.as_str());

        cache.put_base_rootfs(
            priv_key_a,
            super::CachedBaseRootfsEntry {
                resolved_oci_digest: "sha256:private-app".to_owned(),
                rootfs_digest: base_blob.digest.as_str().to_owned(),
                erofs_digest: None,
                oci_metadata: TemplateOciMetadata::default(),
                init_path: Some("/sbin/mabox-init".to_owned()),
                last_used_unix_ms: 100,
            },
        );
        // Tenant B MUST NOT hit Tenant A's private authenticated base!
        assert!(
            cache
                .lookup_verified_base(&store, &priv_key_b, 200)
                .is_none()
        );

        // 2. Pre-StartCmd step cache keys exclude StartCmd / ReadyCmd and mark Env non-mutating.
        let steps_v1 = vec![
            TemplateBuildStep::Env {
                vars: BTreeMap::from([("APP_ENV".to_owned(), "prod".to_owned())]),
            },
            TemplateBuildStep::Run {
                cmd: "echo step1".to_owned(),
                cwd: None,
                env: BTreeMap::new(),
            },
            TemplateBuildStep::Run {
                cmd: "echo step2".to_owned(),
                cwd: None,
                env: BTreeMap::new(),
            },
            TemplateBuildStep::Run {
                cmd: "echo step3-v1".to_owned(),
                cwd: None,
                env: BTreeMap::new(),
            },
            TemplateBuildStep::StartCmd {
                args: vec!["python3".to_owned(), "srv.py".to_owned()],
                cwd: None,
            },
            TemplateBuildStep::ReadyCmd {
                cmd: "true".to_owned(),
                timeout_ms: Some(1_000),
            },
        ];
        let step_keys_v1 = super::compute_cacheable_step_keys(
            "tenant-a",
            "sha256:python312",
            &steps_v1,
            "amd64",
            None,
            "ga-v1",
        );
        assert_eq!(
            step_keys_v1.len(),
            4,
            "StartCmd and ReadyCmd must be excluded from disk step cache"
        );
        assert!(!step_keys_v1[0].2, "Env step must not checkpoint disk");
        assert!(step_keys_v1[1].2);
        assert!(step_keys_v1[2].2);
        assert!(step_keys_v1[3].2);

        // Execute steps_v1 with step cache recording on InMemoryRuntime.
        let mut rt = InMemoryRuntime::new(InMemoryRuntimeConfig::default());
        let sb1 = SandboxId::new("tmpl-build-v1").expect("id");
        let sb_spec = mabox_core::SandboxSpec {
            image_ref: format!("cas://{}", base_blob.digest),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        rt.launch(&sb1, &sb_spec).expect("launch v1");
        let mut meta_v1 = TemplateOciMetadata::default();
        let mut req_id = 1_u64;
        let mut logs_v1 = Vec::new();
        super::run_build_steps_with_step_cache_on_runtime(
            &mut rt,
            &sb1,
            &steps_v1,
            0,
            &mut meta_v1,
            &mut req_id,
            &mut logs_v1,
            Some(super::StepCacheRecorder {
                tenant: "tenant-a",
                base_rootfs_digest: base_blob.digest.as_str(),
                cacheable_steps: &step_keys_v1,
                storage: &store,
                cache: &mut cache,
                now_unix_ms: 300,
            }),
        )
        .expect("run v1 steps");

        // Commit backing DiskOnly checkpoint manifests in LayerStore matching recorded step entries
        // (InMemoryRuntime keeps checkpoints in memory, so mirror them into `store` to test
        // `find_longest_verified_step_prefix` verification!).
        for (_, key, is_mutating) in &step_keys_v1 {
            if *is_mutating {
                let entry = cache
                    .step_checkpoints
                    .get(key)
                    .expect("mutating step cached");
                let _ = store
                    .commit_disk_only_checkpoint_from_extent_reader(
                        &entry.source_sandbox,
                        &entry.checkpoint_id,
                        &base_blob,
                        &[],
                        |_off, _buf| Ok(()),
                        None,
                        BTreeMap::new(),
                        true,
                    )
                    .expect("commit backing disk-only checkpoint");
            }
        }
        // Env step must NOT exist in step_checkpoints!
        assert!(!cache.step_checkpoints.contains_key(&step_keys_v1[0].1));

        // 3. Persist & reload cache index; modify step 4 (index 3) -> longest-prefix hits step 3 (index 2)!
        cache.save(&cache_path).expect("save cache index");
        let mut reloaded = super::TemplateBuildCacheIndex::load(&cache_path);

        let mut steps_v2 = steps_v1.clone();
        steps_v2[3] = TemplateBuildStep::Run {
            cmd: "echo step3-v2".to_owned(),
            cwd: None,
            env: BTreeMap::new(),
        };
        let step_keys_v2 = super::compute_cacheable_step_keys(
            "tenant-a",
            "sha256:python312",
            &steps_v2,
            "amd64",
            None,
            "ga-v1",
        );
        let (hit_idx, hit_entry) = reloaded
            .find_longest_verified_step_prefix(&store, "tenant-a", &step_keys_v2, 400)
            .expect("longest prefix hits step index 2");
        assert_eq!(hit_idx, 2);
        assert_eq!(
            hit_entry
                .oci_metadata
                .env
                .get("APP_ENV")
                .map(String::as_str),
            Some("prod")
        );

        // Tenant B with identical steps MUST NOT hit Tenant A's step cache!
        let step_keys_tenant_b = super::compute_cacheable_step_keys(
            "tenant-b",
            "sha256:python312",
            &steps_v2,
            "amd64",
            None,
            "ga-v1",
        );
        assert!(
            reloaded
                .find_longest_verified_step_prefix(&store, "tenant-b", &step_keys_tenant_b, 400)
                .is_none()
        );

        // Build v2 resumes at `hit_idx + 1` (skips Env, step1, step2) and runs ONLY step3-v2!
        let sb2 = SandboxId::new("tmpl-build-v2").expect("id2");
        rt.launch(&sb2, &sb_spec).expect("launch v2");
        let mut meta_v2 = hit_entry.oci_metadata;
        let mut logs_v2 = Vec::new();
        super::run_build_steps_with_step_cache_on_runtime(
            &mut rt,
            &sb2,
            &steps_v2,
            hit_idx + 1,
            &mut meta_v2,
            &mut req_id,
            &mut logs_v2,
            None,
        )
        .expect("run v2 tail steps");
        assert!(
            !logs_v2
                .iter()
                .any(|l| l.contains("echo step1") || l.contains("echo step2")),
            "cached prefix steps must be skipped: {logs_v2:?}"
        );
        assert!(logs_v2.iter().any(|l| l.contains("echo step3-v2")));

        // 4. Tenant-scoped full_cache_key zero-VM hit verification.
        let spec_v1 = TemplateSpec {
            base_image: "python:3.12-slim".to_owned(),
            base_template_id: None,
            isolation_class: None,
            steps: steps_v1,
            vcpu_count: 1,
            memory_mib: 512,
            disk_size_mib: None,
            arch: "amd64".to_owned(),
            pool: "default".to_owned(),
            build_network_allowed_hosts: Vec::new(),
            registry_auth_ref: None,
            bake_snapshot: false,
            profile: None,
            harness: None,
            auto_prewarm: false,
            prewarm_replicas: None,
            gpu_count: 0,
            dockerfile: None,
        };
        let full_key_a = super::compute_full_template_cache_key(
            "tenant-a",
            "sha256:python312",
            &spec_v1,
            false,
            "ga-v1",
            "compat-1",
        );
        reloaded.put_full_build(
            full_key_a.clone(),
            super::CachedFullBuildEntry {
                tenant: "tenant-a".to_owned(),
                resolved_oci_digest: Some("sha256:python312".to_owned()),
                rootfs_digest: Some(base_blob.digest.as_str().to_owned()),
                erofs_digest: None,
                erofs_chunk_index_digest: None,
                golden_snapshot: None,
                compat_class_id: Some("compat-1".to_owned()),
                golden_vcpu_count: None,
                golden_memory_mib: None,
                golden_tap_enabled: None,
                golden_gpu_compat: None,
                init_path: Some("/sbin/mabox-init".to_owned()),
                oci_metadata: meta_v1,
                cache_key: full_key_a.clone(),
                last_used_unix_ms: 500,
            },
        );
        assert!(
            reloaded
                .lookup_verified_full(&store, "tenant-a", &full_key_a, 600)
                .is_some()
        );
        assert!(
            reloaded
                .lookup_verified_full(&store, "tenant-b", &full_key_a, 600)
                .is_none(),
            "full_cache_key must never leak across tenants"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn format_template_bake_sandbox_name_bounds_unix_socket_length() {
        // Short tenant + template preserves human-readable form.
        assert_eq!(
            super::format_template_bake_sandbox_name("acme", "py-base", 1),
            "tmpl-acme-py-base-v1"
        );

        // Long OCI template names collapse deterministically well below SUN_LEN.
        let long_a = super::format_template_bake_sandbox_name(
            "computesdk-bench",
            "oci-ubuntu-24-04-19a0a084-2c-2048m",
            1,
        );
        let long_a_repeat = super::format_template_bake_sandbox_name(
            "computesdk-bench",
            "oci-ubuntu-24-04-19a0a084-2c-2048m",
            1,
        );
        let long_b = super::format_template_bake_sandbox_name(
            "computesdk-bench",
            "oci-ubuntu-24-04-19a0a084-4c-8192m",
            1,
        );
        assert_eq!(long_a, long_a_repeat);
        assert_ne!(long_a, long_b);
        assert!(long_a.starts_with("tmpl-"));
        assert!(long_a.ends_with("-v1"));
        assert!(long_a.len() <= 24, "unexpectedly long bake name: {long_a}");
        assert!(
            mabox_core::SandboxId::new(long_a.clone()).is_ok(),
            "bake name must be a valid SandboxId: {long_a}"
        );
        // Full Linux socket path with a generous 40-byte state_dir must remain < 104B (macOS/Linux SUN_LEN).
        let worst_sock =
            format!("/var/lib/mabox/production/worker/state/sandboxes/{long_a}/guest.vsock_1025");
        assert!(
            worst_sock.len() < 104,
            "socket path {} ({}B) risks exceeding SUN_LEN",
            worst_sock,
            worst_sock.len()
        );
    }

    #[test]
    fn stale_purge_removes_orphaned_gdsf_meta_across_all_tiers() {
        use super::{
            CachedBaseRootfsEntry, CachedFullBuildEntry, CachedStepCheckpointEntry,
            TemplateBuildCacheIndex, TemplateOciMetadata,
        };
        use mabox_storage::LayerStore;
        use std::fs;

        let root =
            std::env::temp_dir().join(format!("mabox-tmpl-gdsf-purge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let store = LayerStore::open_local_fs(root.join("storage"));
        let mut cache = TemplateBuildCacheIndex::default();

        // 1. Stale base_rootfs entry whose CAS blob does not exist.
        cache.put_base_rootfs(
            "base-stale".to_owned(),
            CachedBaseRootfsEntry {
                rootfs_digest: "0000000000000000000000000000000000000000000000000000000000000000"
                    .to_owned(),
                erofs_digest: None,
                init_path: None,
                resolved_oci_digest: "sha256:stale-base".to_owned(),
                oci_metadata: TemplateOciMetadata::default(),
                last_used_unix_ms: 100,
            },
        );
        // 2. Stale full_build entry whose rootfs CAS blob does not exist.
        cache.put_full_build(
            "full-stale".to_owned(),
            CachedFullBuildEntry {
                tenant: "tenant-a".to_owned(),
                resolved_oci_digest: Some("sha256:stale-full".to_owned()),
                rootfs_digest: Some(
                    "1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
                ),
                erofs_digest: None,
                erofs_chunk_index_digest: None,
                golden_snapshot: None,
                compat_class_id: None,
                golden_vcpu_count: None,
                golden_memory_mib: None,
                golden_tap_enabled: None,
                golden_gpu_compat: None,
                init_path: None,
                oci_metadata: TemplateOciMetadata::default(),
                cache_key: "full-stale".to_owned(),
                last_used_unix_ms: 100,
            },
        );
        // 3. Stale step_checkpoint entry whose checkpoint does not exist.
        cache.put_step_checkpoint(
            "step-stale".to_owned(),
            CachedStepCheckpointEntry {
                tenant: "tenant-a".to_owned(),
                base_rootfs_digest:
                    "2222222222222222222222222222222222222222222222222222222222222222".to_owned(),
                source_sandbox: "sb-missing".to_owned(),
                checkpoint_id: "cp-missing".to_owned(),
                oci_metadata: TemplateOciMetadata::default(),
                last_used_unix_ms: 100,
            },
        );
        assert_eq!(cache.gdsf_meta.len(), 3);

        assert!(
            cache
                .lookup_verified_base(&store, "base-stale", 200)
                .is_none()
        );
        assert!(
            cache
                .lookup_verified_full(&store, "tenant-a", "full-stale", 200)
                .is_none()
        );
        assert!(
            cache
                .find_longest_verified_step_prefix(
                    &store,
                    "tenant-a",
                    &[(0, "step-stale".to_owned(), true)],
                    200,
                )
                .is_none()
        );

        assert!(
            cache.base_rootfs.is_empty()
                && cache.full_builds.is_empty()
                && cache.step_checkpoints.is_empty(),
            "all stale entries must be purged from tier maps"
        );
        assert!(
            cache.gdsf_meta.is_empty(),
            "stale purge must also remove orphaned gdsf_meta entries, remaining={:?}",
            cache.gdsf_meta.keys().collect::<Vec<_>>()
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn copy_host_file_chunked_via_exec_avoids_e2big_and_preserves_bytes_and_mode() {
        use std::collections::BTreeMap;
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        use mabox_core::{SandboxId, SandboxSpec};

        use crate::{CheckpointRef, ExecRequest, GuestExecResult, RuntimeControl};

        struct RecordingExecRuntime {
            commands: Vec<ExecRequest>,
        }

        impl RuntimeControl for RecordingExecRuntime {
            type Error = String;

            fn launch(&mut self, _id: &SandboxId, _spec: &SandboxSpec) -> Result<(), Self::Error> {
                Ok(())
            }

            fn exec(
                &mut self,
                _id: &SandboxId,
                req: &ExecRequest,
            ) -> Result<GuestExecResult, Self::Error> {
                self.commands.push(req.clone());
                Ok(GuestExecResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                })
            }

            fn snapshot(
                &mut self,
                _id: &SandboxId,
                _checkpoint: &CheckpointRef,
            ) -> Result<(), Self::Error> {
                Ok(())
            }

            fn live_disk_snapshot(
                &mut self,
                _id: &SandboxId,
                _checkpoint: &CheckpointRef,
                _metadata: &BTreeMap<String, String>,
            ) -> Result<(), Self::Error> {
                Ok(())
            }

            fn restore(
                &mut self,
                _id: &SandboxId,
                _checkpoint: &CheckpointRef,
            ) -> Result<(), Self::Error> {
                Ok(())
            }

            fn restore_from(
                &mut self,
                _id: &SandboxId,
                _source_sandbox: &str,
                _checkpoint: &CheckpointRef,
            ) -> Result<(), Self::Error> {
                Ok(())
            }

            fn pause(&mut self, _id: &SandboxId) -> Result<(), Self::Error> {
                Ok(())
            }

            fn resume(&mut self, _id: &SandboxId) -> Result<(), Self::Error> {
                Ok(())
            }

            fn destroy(&mut self, _id: &SandboxId) -> Result<(), Self::Error> {
                Ok(())
            }
        }

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let src = std::env::temp_dir().join(format!(
            "mabox-copy-chunked-test-{}-{stamp}.bin",
            std::process::id()
        ));
        // 150 KiB exceeds Linux 128 KiB MAX_ARG_STRLEN if sent in a single argv.
        let raw: Vec<u8> = (0..(150 * 1024))
            .map(|i| u8::try_from((i * 13) % 256).unwrap_or(0))
            .collect();
        fs::write(&src, &raw).expect("write source");

        let mut rt = RecordingExecRuntime {
            commands: Vec::new(),
        };
        let sb = SandboxId::new("tmpl-copy-test").expect("sb");
        let mut next_req = 1_u64;
        let copied = super::copy_host_file_chunked_via_exec(
            &mut rt,
            &sb,
            &src,
            "/opt/data/model.bin",
            0o755,
            None,
            &BTreeMap::new(),
            &mut next_req,
        )
        .expect("chunked copy succeeds");
        assert_eq!(copied, raw.len() as u64);

        // 150 KiB / 32 KiB = 5 chunks + 1 chmod call = 6 exec invocations.
        assert_eq!(rt.commands.len(), 6);
        let mut decoded_bytes = Vec::with_capacity(raw.len());
        for (idx, cmd) in rt.commands[..5].iter().enumerate() {
            assert_eq!(cmd.program, "/bin/sh");
            // Every individual argv stays well under Linux 128 KiB MAX_ARG_STRLEN.
            for arg in &cmd.args {
                assert!(
                    arg.len() < 64 * 1024,
                    "chunk {idx} arg length {} approached MAX_ARG_STRLEN",
                    arg.len()
                );
            }
            if idx == 0 {
                assert!(cmd.args[1].contains(" > \"$1\""));
            } else {
                assert!(cmd.args[1].contains(" >> \"$1\""));
            }
            let chunk_bytes = openssl::base64::decode_block(&cmd.args[4]).expect("valid base64");
            decoded_bytes.extend_from_slice(&chunk_bytes);
        }
        assert_eq!(rt.commands[5].args[4], "755");
        assert_eq!(decoded_bytes, raw);

        let _ = fs::remove_file(&src);
    }

    #[test]
    fn staged_template_blob_guard_validates_resolves_and_cleans_up_on_drop() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let temp_dir = std::env::temp_dir().join(format!(
            "mabox-staged-blob-test-{}-{stamp}",
            std::process::id()
        ));
        fs::create_dir_all(&temp_dir).expect("mkdir temp dir");

        let valid_sha = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let short_hex = "deadbeef";
        let non_hex_64 = "z".repeat(64);
        let missing_sha = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

        let valid_file = temp_dir.join("valid.bin");
        let short_file = temp_dir.join("short.bin");
        let non_hex_file = temp_dir.join("nonhex.bin");
        let nonexistent_file = temp_dir.join("does-not-exist.bin");
        fs::write(&valid_file, b"blob-payload").expect("write valid");
        fs::write(&short_file, b"short").expect("write short");
        fs::write(&non_hex_file, b"nonhex").expect("write nonhex");

        let guard = super::StagedTemplateBlobGuard::new(
            vec![
                (valid_sha.to_ascii_uppercase(), valid_file.clone()),
                (short_hex.to_owned(), short_file),
                (non_hex_64.clone(), non_hex_file),
                (missing_sha.to_owned(), nonexistent_file),
            ],
            Some(temp_dir.clone()),
        );

        // Valid 64-char hex resolves with and without `blob://` prefix (case-insensitive).
        assert_eq!(
            super::resolve_staged_template_blob(&format!(
                "  blob://{}  ",
                valid_sha.to_ascii_uppercase()
            )),
            Some(valid_file.clone())
        );
        assert_eq!(
            super::resolve_staged_template_blob(valid_sha),
            Some(valid_file)
        );
        // Short valid-hex digest MUST be rejected even when present in map.
        assert_eq!(
            super::resolve_staged_template_blob(&format!("blob://{short_hex}")),
            None
        );
        // 64-char non-hex digest MUST be rejected even when present in map.
        assert_eq!(
            super::resolve_staged_template_blob(&format!("blob://{non_hex_64}")),
            None
        );
        // Registered digest pointing to missing file returns None.
        assert_eq!(
            super::resolve_staged_template_blob(&format!("blob://{missing_sha}")),
            None
        );
        // Unregistered valid digest returns None.
        assert_eq!(
            super::resolve_staged_template_blob(
                "blob://0000000000000000000000000000000000000000000000000000000000000000"
            ),
            None
        );
        assert!(temp_dir.is_dir());

        // Dropping the guard unregisters digests and removes temp_dir.
        drop(guard);
        assert_eq!(
            super::resolve_staged_template_blob(&format!("blob://{valid_sha}")),
            None
        );
        assert!(
            !temp_dir.exists(),
            "StagedTemplateBlobGuard::drop must remove temp_dir"
        );
    }

    #[test]
    fn base64_encode_chunk_handles_all_padding_and_high_bit_cases() {
        assert_eq!(super::base64_encode_chunk(b""), "");
        assert_eq!(super::base64_encode_chunk(b"f"), "Zg==");
        assert_eq!(super::base64_encode_chunk(b"fo"), "Zm8=");
        assert_eq!(super::base64_encode_chunk(b"foo"), "Zm9v");
        assert_eq!(super::base64_encode_chunk(b"foob"), "Zm9vYg==");
        assert_eq!(super::base64_encode_chunk(b"fooba"), "Zm9vYmE=");
        assert_eq!(super::base64_encode_chunk(b"foobar"), "Zm9vYmFy");
        assert_eq!(
            super::base64_encode_chunk(&[0xff, 0xfe, 0xfd, 0x00]),
            "//79AA=="
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn run_build_steps_copy_supports_staged_blob_direct_copy_and_chunked_fallback() {
        use std::collections::BTreeMap;
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        use mabox_control::{TemplateBuildStep, TemplateOciMetadata};
        use mabox_core::{SandboxId, SandboxSpec};

        use crate::{CheckpointRef, ExecRequest, GuestExecResult, RuntimeControl};

        struct CopyTestRuntime {
            direct_copy: bool,
            direct_copies: Vec<(String, Vec<u8>, u32)>,
            exec_calls: Vec<ExecRequest>,
            fail_exec_on_call: Option<usize>,
        }

        impl RuntimeControl for CopyTestRuntime {
            type Error = String;
            fn launch(&mut self, _id: &SandboxId, _spec: &SandboxSpec) -> Result<(), Self::Error> {
                Ok(())
            }
            fn exec(
                &mut self,
                _id: &SandboxId,
                req: &ExecRequest,
            ) -> Result<GuestExecResult, Self::Error> {
                let idx = self.exec_calls.len();
                self.exec_calls.push(req.clone());
                let exit_code = i32::from(self.fail_exec_on_call == Some(idx));
                Ok(GuestExecResult {
                    exit_code,
                    stdout: Vec::new(),
                    stderr: if exit_code == 0 {
                        Vec::new()
                    } else {
                        b"boom".to_vec()
                    },
                })
            }
            fn snapshot(
                &mut self,
                _id: &SandboxId,
                _cp: &CheckpointRef,
            ) -> Result<(), Self::Error> {
                Ok(())
            }
            fn live_disk_snapshot(
                &mut self,
                _id: &SandboxId,
                _cp: &CheckpointRef,
                _metadata: &BTreeMap<String, String>,
            ) -> Result<(), Self::Error> {
                Ok(())
            }
            fn restore(&mut self, _id: &SandboxId, _cp: &CheckpointRef) -> Result<(), Self::Error> {
                Ok(())
            }
            fn restore_from(
                &mut self,
                _id: &SandboxId,
                _src: &str,
                _cp: &CheckpointRef,
            ) -> Result<(), Self::Error> {
                Ok(())
            }
            fn pause(&mut self, _id: &SandboxId) -> Result<(), Self::Error> {
                Ok(())
            }
            fn resume(&mut self, _id: &SandboxId) -> Result<(), Self::Error> {
                Ok(())
            }
            fn destroy(&mut self, _id: &SandboxId) -> Result<(), Self::Error> {
                Ok(())
            }
            fn copy_host_file_into_sandbox(
                &mut self,
                _id: &SandboxId,
                host_src: &std::path::Path,
                dest: &str,
                mode: u32,
            ) -> Result<Option<u64>, Self::Error> {
                if !self.direct_copy {
                    return Ok(None);
                }
                let bytes = fs::read(host_src).map_err(|e| e.to_string())?;
                let len = bytes.len() as u64;
                self.direct_copies.push((dest.to_owned(), bytes, mode));
                Ok(Some(len))
            }
        }

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mabox-copy-step-test-{}-{stamp}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        let blob_path = dir.join("blob.bin");
        fs::write(&blob_path, b"from-blob-store").expect("write blob");
        let sha = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
        let _guard =
            super::StagedTemplateBlobGuard::new(vec![(sha.to_owned(), blob_path)], Some(dir));

        let sb = SandboxId::new("tmpl-copy-step").expect("sb");
        let mut meta = TemplateOciMetadata::default();
        let mut req_id = 1_u64;
        let mut logs = Vec::new();

        // 1. Direct copy via staged blob + inline base64.
        let mut rt = CopyTestRuntime {
            direct_copy: true,
            direct_copies: Vec::new(),
            exec_calls: Vec::new(),
            fail_exec_on_call: None,
        };
        let steps = vec![
            TemplateBuildStep::Copy {
                dest: "/opt/blob.bin".to_owned(),
                content_base64: String::new(),
                content_blob_ref: Some(format!("blob://{sha}")),
                mode: Some(0o100_750),
            },
            TemplateBuildStep::Copy {
                dest: "/opt/inline.txt".to_owned(),
                content_base64: "aGVsbG8=".to_owned(),
                content_blob_ref: None,
                mode: None,
            },
        ];
        super::run_build_steps_on_runtime(&mut rt, &sb, &steps, &mut meta, &mut req_id, &mut logs)
            .expect("direct copy steps succeed");
        assert_eq!(rt.direct_copies.len(), 2);
        assert_eq!(rt.direct_copies[0].0, "/opt/blob.bin");
        assert_eq!(rt.direct_copies[0].1, b"from-blob-store");
        assert_eq!(rt.direct_copies[0].2, 0o750);
        assert_eq!(rt.direct_copies[1].0, "/opt/inline.txt");
        assert_eq!(rt.direct_copies[1].1, b"hello");
        assert_eq!(rt.direct_copies[1].2, 0o644);
        // Only the final `sync` command should be invoked via `exec`.
        assert_eq!(rt.exec_calls.len(), 1);
        assert_eq!(rt.exec_calls[0].args, vec!["-c", "sync"]);

        // 2. Missing blob fails cleanly.
        let missing_step = vec![TemplateBuildStep::Copy {
            dest: "/opt/missing.bin".to_owned(),
            content_base64: String::new(),
            content_blob_ref: Some(
                "blob://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_owned(),
            ),
            mode: None,
        }];
        assert!(
            super::run_build_steps_on_runtime(
                &mut rt,
                &sb,
                &missing_step,
                &mut meta,
                &mut req_id,
                &mut logs,
            )
            .is_err()
        );

        // 3. Empty file chunked fallback + failing chunk / chmod errors.
        let mut rt_fallback = CopyTestRuntime {
            direct_copy: false,
            direct_copies: Vec::new(),
            exec_calls: Vec::new(),
            fail_exec_on_call: None,
        };
        let empty_step = vec![TemplateBuildStep::Copy {
            dest: "/opt/empty.txt".to_owned(),
            content_base64: String::new(),
            content_blob_ref: None,
            mode: Some(0o600),
        }];
        super::run_build_steps_on_runtime(
            &mut rt_fallback,
            &sb,
            &empty_step,
            &mut meta,
            &mut req_id,
            &mut logs,
        )
        .expect("empty file chunked fallback succeeds");
        // 1 empty chunk + 1 chmod + 1 final `sync`.
        assert_eq!(rt_fallback.exec_calls.len(), 3);

        rt_fallback.exec_calls.clear();
        rt_fallback.fail_exec_on_call = Some(0);
        assert!(
            super::run_build_steps_on_runtime(
                &mut rt_fallback,
                &sb,
                &empty_step,
                &mut meta,
                &mut req_id,
                &mut logs,
            )
            .is_err()
        );

        rt_fallback.exec_calls.clear();
        rt_fallback.fail_exec_on_call = Some(1);
        assert!(
            super::run_build_steps_on_runtime(
                &mut rt_fallback,
                &sb,
                &empty_step,
                &mut meta,
                &mut req_id,
                &mut logs,
            )
            .is_err()
        );
    }

    #[test]
    fn cached_full_build_entry_to_outcome_preserves_all_fields_and_hit_log() {
        let entry = super::CachedFullBuildEntry {
            tenant: "default".to_owned(),
            resolved_oci_digest: Some("sha256:oci".to_owned()),
            rootfs_digest: Some("sha256:rootfs".to_owned()),
            erofs_digest: Some("sha256:erofs".to_owned()),
            erofs_chunk_index_digest: Some("sha256:chunk-idx".to_owned()),
            golden_snapshot: None,
            compat_class_id: Some("compat-1".to_owned()),
            golden_vcpu_count: Some(2),
            golden_memory_mib: Some(1024),
            golden_tap_enabled: Some(true),
            golden_gpu_compat: None,
            init_path: Some("/sbin/init".to_owned()),
            oci_metadata: super::TemplateOciMetadata::default(),
            cache_key: "cache-key-123".to_owned(),
            last_used_unix_ms: 42,
        };
        let outcome = entry.to_outcome("cache hit".to_owned());
        assert_eq!(outcome.resolved_oci_digest.as_deref(), Some("sha256:oci"));
        assert_eq!(outcome.rootfs_digest.as_deref(), Some("sha256:rootfs"));
        assert_eq!(outcome.erofs_digest.as_deref(), Some("sha256:erofs"));
        assert_eq!(
            outcome.erofs_chunk_index_digest.as_deref(),
            Some("sha256:chunk-idx")
        );
        assert_eq!(outcome.compat_class_id.as_deref(), Some("compat-1"));
        assert_eq!(outcome.golden_vcpu_count, Some(2));
        assert_eq!(outcome.golden_memory_mib, Some(1024));
        assert_eq!(outcome.golden_tap_enabled, Some(true));
        assert_eq!(outcome.init_path.as_deref(), Some("/sbin/init"));
        assert_eq!(outcome.cache_key.as_deref(), Some("cache-key-123"));
        assert_eq!(outcome.logs, vec!["cache hit".to_owned()]);
    }

    #[test]
    fn wait_for_build_sandbox_ready_succeeds_on_running_and_times_out_on_missing() {
        use mabox_core::{SandboxId, SandboxSpec};
        use std::time::Duration;

        let mut rt = crate::InMemoryRuntime::default();
        let missing_id = SandboxId::new("sb-missing-ready").expect("sandbox id");
        let mut req_id = 1_u64;
        let err = super::wait_for_build_sandbox_ready(
            &mut rt,
            &missing_id,
            &mut req_id,
            Duration::from_millis(20),
        );
        assert!(err.is_err(), "missing sandbox must time out");
        assert!(req_id > 1, "readiness probe must issue at least one exec");

        let running_id = SandboxId::new("sb-running-ready").expect("sandbox id");
        crate::RuntimeControl::launch(
            &mut rt,
            &running_id,
            &SandboxSpec {
                image_ref: "test:latest".to_owned(),
                vcpu_count: 1,
                memory_mib: 128,
                hard_ttl: None,
                lease_ttl: None,
                renewal_window: Duration::from_secs(10),
            },
        )
        .expect("launch in-memory sandbox");
        let before = req_id;
        super::wait_for_build_sandbox_ready(
            &mut rt,
            &running_id,
            &mut req_id,
            Duration::from_millis(100),
        )
        .expect("running sandbox becomes ready");
        assert!(req_id > before);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn issue_97_oci_prefix_cache_gdsf_remote_hydration_observed_ring_and_airgap_policy() {
        use std::sync::Arc;
        use std::time::{SystemTime, UNIX_EPOCH};

        use mabox_control::{NetworkAction, NetworkMode, TemplateSpec};
        use mabox_storage::{
            ArtifactBackend, DiskDeltaExtent, DiskDeltaRef, FilesystemObjectStore, LayerStore,
            LayerStoreConfig, ObjectArtifactBackend,
        };

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let root = std::env::temp_dir().join(format!(
            "mabox-tmpl-oci-prefix-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("mkdir");
        let remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(root.join("remote")),
        ));
        let worker_a = LayerStore::with_backend(
            root.join("worker-a"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        )
        .with_chunked_lazy_rootfs(true)
        .with_rootfs_chunk_min_bytes(256 * 1024);
        let worker_b = LayerStore::with_backend(
            root.join("worker-b"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        )
        .with_chunked_lazy_rootfs(true);

        // Publish a pure-disk base + multi-blob derived flat view on worker A.
        let mut base_bytes = vec![0_u8; 512 * 1024];
        base_bytes[..4096].fill(0x55);
        let base_path = root.join("base.ext4");
        std::fs::write(&base_path, &base_bytes).expect("write base");
        let base_blob = worker_a.put_file(&base_path).expect("put base");
        worker_a
            .build_and_publish_rootfs_chunk_index(&base_blob.digest)
            .expect("publish chunk idx");

        let d_path = root.join("delta.bin");
        std::fs::write(&d_path, vec![0xAA_u8; 4096]).expect("write delta");
        let d_blob = worker_a.put_file(&d_path).expect("put delta");
        let delta = DiskDeltaRef {
            logical_bytes: base_bytes.len() as u64,
            block_bytes: 4096,
            packed_blob: Some(d_blob),
            extents: vec![DiskDeltaExtent {
                offset_bytes: 256 * 1024,
                length_bytes: 4096,
                blob_offset_bytes: 0,
            }],
        };
        let target_diff_ids = vec!["sha256:l0".to_owned(), "sha256:l1".to_owned()];
        let derived_digest =
            super::compute_derived_flat_rootfs_digest(&base_blob.digest, &delta, &target_diff_ids);
        let derived_digest_other = super::compute_derived_flat_rootfs_digest(
            &base_blob.digest,
            &delta,
            &["sha256:l0".to_owned(), "sha256:l2".to_owned()],
        );
        assert_ne!(derived_digest, derived_digest_other);
        let derived = worker_a
            .derive_multi_blob_rootfs_chunk_index_with_report(
                &base_blob.digest,
                &derived_digest,
                &delta,
                16,
                0,
            )
            .expect("derive")
            .expect("derived view");

        let prefix_entry = super::CachedOciPrefixEntry {
            prefix_key: "cafebabe00112233".to_owned(),
            diff_ids: target_diff_ids.clone(),
            rootfs_digest: derived_digest.as_str().to_owned(),
            logical_bytes: base_bytes.len() as u64,
            chain_depth: derived.index.chunk_index.chain_depth,
            accumulated_dead_bytes: derived.index.chunk_index.accumulated_dead_bytes,
            oci_metadata: super::TemplateOciMetadata::default(),
            init_path: Some("/sbin/mabox-init".to_owned()),
            last_used_unix_ms: 1_000,
        };
        let remote_entry =
            super::to_remote_oci_prefix_entry(&prefix_entry).expect("valid remote entry");
        worker_a
            .publish_oci_prefix_entry(&remote_entry)
            .expect("publish remote prefix");

        // Cold worker B has empty local cache, hydrates prefix from remote OSS, and verifies
        // the derived multi-blob RootfsChunkIndex without any monolithic raw blob!
        let mut cache_b = super::TemplateBuildCacheIndex::default();
        let hydrated = cache_b
            .lookup_verified_oci_prefix(&worker_b, "cafebabe00112233", 2_000)
            .expect("worker B must hydrate remote OCI prefix");
        assert_eq!(hydrated.rootfs_digest, derived_digest.as_str());
        assert_eq!(hydrated.last_used_unix_ms, 2_000);
        assert!(cache_b.oci_prefixes.contains_key("cafebabe00112233"));
        // Live oci_prefixes entry retains its GDSF metadata when absent from other tiers.
        assert!(cache_b.gdsf_meta.contains_key("cafebabe00112233"));
        cache_b.remove_gdsf_meta_if_unreferenced("cafebabe00112233");
        assert!(cache_b.gdsf_meta.contains_key("cafebabe00112233"));

        // Stale/corrupt local prefix entry is purged fail-closed.
        let mut stale = prefix_entry.clone();
        stale.prefix_key = "dead000011112222".to_owned();
        stale.rootfs_digest = "0".repeat(64);
        cache_b.put_oci_prefix_with_cost(stale.prefix_key.clone(), stale, 100, 4096);
        assert!(
            cache_b
                .lookup_verified_oci_prefix(&worker_b, "dead000011112222", 3_000)
                .is_none()
        );
        assert!(!cache_b.oci_prefixes.contains_key("dead000011112222"));
        assert!(!cache_b.gdsf_meta.contains_key("dead000011112222"));

        // Observed diff_ids ring deduplicates, preserves recency order, and enforces capacity.
        cache_b.record_observed_oci_diff_ids(Vec::new());
        assert_eq!(cache_b.observed_oci_diff_ids.len(), 0);
        cache_b.record_observed_oci_diff_ids(vec!["sha256:a".to_owned()]);
        cache_b.record_observed_oci_diff_ids(vec!["sha256:b".to_owned()]);
        cache_b.record_observed_oci_diff_ids(vec!["sha256:a".to_owned()]);
        assert_eq!(
            cache_b.observed_oci_diff_ids,
            vec![vec!["sha256:b".to_owned()], vec!["sha256:a".to_owned()]]
        );
        for i in 0..520_u32 {
            cache_b.record_observed_oci_diff_ids(vec![format!("sha256:seq-{i}")]);
        }
        assert_eq!(cache_b.observed_oci_diff_ids.len(), 512);
        assert_eq!(
            cache_b.observed_oci_diff_ids[0],
            vec!["sha256:seq-8".to_owned()]
        );

        // Airgapped OCI suffix policy drops build_network_allowed_hosts and stays Airgapped (INV-S29).
        let spec = TemplateSpec {
            base_image: "ghcr.io/org/app:v1".to_owned(),
            base_template_id: None,
            isolation_class: None,
            steps: Vec::new(),
            vcpu_count: 1,
            memory_mib: 512,
            disk_size_mib: Some(1024),
            arch: "amd64".to_owned(),
            pool: "custom-pool".to_owned(),
            build_network_allowed_hosts: vec!["pypi.org".to_owned()],
            registry_auth_ref: Some("env://SECRET".to_owned()),
            bake_snapshot: false,
            profile: Some("prod-prof".to_owned()),
            harness: None,
            auto_prewarm: false,
            prewarm_replicas: None,
            gpu_count: 0,
            dockerfile: None,
        };
        let suffix_policy =
            super::build_airgapped_oci_suffix_policy(&spec, Some("/sbin/mabox-init".to_owned()));
        assert_eq!(
            suffix_policy.network,
            mabox_control::NetworkPolicy::default()
        );
        assert_eq!(suffix_policy.network.mode, NetworkMode::Airgapped);
        assert_eq!(suffix_policy.network.default_ingress, NetworkAction::Deny);
        assert!(!suffix_policy.network.allow_private_ips);
        assert_eq!(suffix_policy.network.rules.len(), 0);
        assert_eq!(suffix_policy.network.allowed_hosts.len(), 0);
        assert_eq!(suffix_policy.secrets.len(), 0);
        assert_eq!(suffix_policy.mounts.len(), 0);
        assert!(suffix_policy.profile.is_none());
        assert_eq!(suffix_policy.pool, "custom-pool");
        assert_eq!(
            suffix_policy.template_init_path.as_deref(),
            Some("/sbin/mabox-init")
        );
        assert!(suffix_policy.disk_size_mib.is_none());

        // `oci_prefix_ext4_pack_options` honors explicit `disk_size_mib` and sets 2048 MiB sparse
        // headroom when `disk_size_mib` is omitted.
        let explicit_opts = super::oci_prefix_ext4_pack_options(&spec);
        assert_eq!(explicit_opts.size_mib, Some(1024));
        let mut auto_spec = spec.clone();
        auto_spec.disk_size_mib = None;
        let auto_opts = super::oci_prefix_ext4_pack_options(&auto_spec);
        assert_eq!(auto_opts.size_mib, None);
        assert!(auto_opts.headroom_mib >= 2048);

        // Blocking OCI plan + selective layer descriptor pull against a local `oci-layout://`.
        let layout_dir = root.join("oci-layout");
        let blobs_dir = layout_dir.join("blobs/sha256");
        std::fs::create_dir_all(&blobs_dir).expect("mkdir layout blobs");
        let mut tar_buf = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut tar_buf);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(4);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tb.append_data(&mut hdr, "hi.txt", &b"test"[..])
                .expect("append");
            tb.finish().expect("finish");
        }
        let layer_hex = mabox_storage::Digest::from_bytes(&tar_buf)
            .as_str()
            .to_owned();
        let layer_digest = format!("sha256:{layer_hex}");
        std::fs::write(blobs_dir.join(&layer_hex), &tar_buf).expect("write layer blob");
        let cfg_bytes = serde_json::to_vec(&serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "config": { "WorkingDir": "/app" },
            "rootfs": { "type": "layers", "diff_ids": [layer_digest] }
        }))
        .expect("cfg json");
        let cfg_hex = mabox_storage::Digest::from_bytes(&cfg_bytes)
            .as_str()
            .to_owned();
        let cfg_digest = format!("sha256:{cfg_hex}");
        std::fs::write(blobs_dir.join(&cfg_hex), &cfg_bytes).expect("write cfg blob");
        let man_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": cfg_digest,
                "size": cfg_bytes.len()
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": layer_digest,
                "size": tar_buf.len()
            }]
        }))
        .expect("man json");
        let man_hex = mabox_storage::Digest::from_bytes(&man_bytes)
            .as_str()
            .to_owned();
        let man_digest = format!("sha256:{man_hex}");
        std::fs::write(blobs_dir.join(&man_hex), &man_bytes).expect("write man blob");
        let idx_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": man_digest,
                "size": man_bytes.len(),
                "platform": { "os": "linux", "architecture": "amd64" }
            }]
        }))
        .expect("idx json");
        std::fs::write(layout_dir.join("index.json"), &idx_bytes).expect("write index.json");
        let mut layout_spec = spec;
        layout_spec.base_image = format!("oci-layout://{}", layout_dir.display());
        layout_spec.registry_auth_ref = None;
        let oci_cache = root.join("oci-cache");
        let resolved_plan =
            super::resolve_oci_image_plan_blocking(&layout_spec, Some(oci_cache.clone()))
                .expect("resolve plan blocking");
        assert_eq!(resolved_plan.layers.len(), 1);
        assert_eq!(resolved_plan.config.rootfs_diff_ids.len(), 1);
        let pulled = super::pull_oci_layer_descriptors_blocking(
            &layout_spec,
            &resolved_plan.layers,
            Some(oci_cache),
        )
        .expect("pull descriptors blocking");
        assert_eq!(pulled.len(), 1);
        assert_eq!(pulled[0].digest, layer_digest);

        // `protect_parent_template_artifacts` expands derived multi-blob RootfsChunkIndex
        // so both `chunked_blob` and `extra_blobs` are marked template-protected (INV-S28).
        let parent = super::ResolvedParentTemplate {
            template_id: "parent-derived".to_owned(),
            version: 1,
            rootfs_digest: Some(derived_digest.as_str().to_owned()),
            erofs_digest: None,
            artifacts_by_format: std::collections::BTreeMap::new(),
            resolved_oci_digest: None,
            init_path: Some("/sbin/mabox-init".to_owned()),
            oci_metadata: super::TemplateOciMetadata::default(),
            cache_key: None,
            golden_snapshot: None,
            golden_snapshots_by_compat: std::collections::BTreeMap::new(),
        };
        let protected = super::protect_parent_template_artifacts(&worker_b, &parent, None);
        assert!(protected.contains(&derived_digest));
        for backing in derived.index.referenced_blob_digests() {
            assert!(
                protected.contains(&backing),
                "protect_parent_template_artifacts must protect backing blob {backing}"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }
}
