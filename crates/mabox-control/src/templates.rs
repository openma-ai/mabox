//! Dynamic OCI-backed template registry & build contract for `mabox`.
//!
//! Templates decouple **build-time** image construction (OCI image ingestion,
//! package installation steps, build-only egress allowlists, Golden Snapshot
//! baking) from **runtime** sandbox policies (per-tenant secrets, egress rules,
//! mounts, and hard TTLs).

use std::collections::BTreeMap;

use mabox_core::IsolationClass;
use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::node::GpuCheckpointCompatSpec;
use mabox_core::fsm::rollout::{
    IncrementalTemplateParentError, check_template_lineage_acyclic,
    is_template_pinned_by_active_incremental_build, validate_incremental_template_parent,
};
use mabox_core::fsm::template_build::{
    PureBuildEngine, PureTemplateBuildPhase, TemplateBuildEvent as FsmTemplateBuildEvent,
    TemplateBuildFsm, TemplateBuildFsmError, TemplateBuildState,
};
use serde::{Deserialize, Serialize};

use crate::{
    ControlError, GoldenSnapshotRef, default_pool_id, is_default_pool_id, normalize_pool_id,
};

/// Lifecycle state of a dynamic sandbox template.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemplateStatus {
    /// Queued and waiting for a builder worker in the target pool to claim it.
    Pending,
    /// Actively pulling OCI layers, running build steps, or baking snapshot.
    Building,
    /// Ready for instant sandbox launches (`cas://` rootfs and/or Golden Snapshot).
    Ready,
    /// Build terminated with an error (inspect `TemplateRecord::error`).
    Failed,
    /// Marked for deletion and manifest cleanup.
    Deleting,
}

impl TemplateStatus {
    /// Projects this template status onto the pure Sans-I/O FVDD
    /// [`mabox_core::fsm::rollout::PureTemplateStatus`].
    #[must_use]
    pub const fn as_fsm_status(self) -> mabox_core::fsm::rollout::PureTemplateStatus {
        match self {
            Self::Pending => mabox_core::fsm::rollout::PureTemplateStatus::Pending,
            Self::Building => mabox_core::fsm::rollout::PureTemplateStatus::Building,
            Self::Ready => mabox_core::fsm::rollout::PureTemplateStatus::Ready,
            Self::Failed => mabox_core::fsm::rollout::PureTemplateStatus::Failed,
            Self::Deleting => mabox_core::fsm::rollout::PureTemplateStatus::Deleting,
        }
    }

    /// Returns the wire/SQL string representation of this status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Building => "building",
            Self::Ready => "ready",
            Self::Failed => "failed",
            Self::Deleting => "deleting",
        }
    }

    /// Returns whether the template has reached a terminal build state.
    #[must_use]
    pub const fn is_terminal_build(self) -> bool {
        matches!(self, Self::Ready | Self::Failed)
    }
}

/// One declarative build instruction executed inside the isolated build microVM
/// after materializing `TemplateSpec::base_image`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TemplateBuildStep {
    /// Execute a shell command inside the build VM (e.g. `apt-get`, `pip`, `npm`).
    Run {
        cmd: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
    },
    /// Persist default environment variables onto the template's runtime metadata.
    Env { vars: BTreeMap<String, String> },
    /// Set the default working directory for sandboxes launched from this template.
    Workdir { path: String },
    /// Write a file into the guest filesystem during build (`content_base64`
    /// decoded on worker, or `content_blob_ref` referencing an uploaded
    /// `blob://<sha256>` artifact for large files >64 KiB).
    Copy {
        dest: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        content_base64: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content_blob_ref: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<u32>,
    },
    /// Launch a long-lived background process before taking the Golden Snapshot.
    StartCmd {
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
    },
    /// Poll a shell command until exit code 0 before sealing the Golden Snapshot.
    ReadyCmd {
        cmd: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
}

/// Extracted OCI image runtime defaults carried on a built template.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TemplateOciMetadata {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entrypoint: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cmd: Vec<String>,
    /// Ordered uncompressed layer digests from OCI Image Config `rootfs.diff_ids` (#97).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rootfs_diff_ids: Vec<String>,
}

const fn default_template_vcpu() -> u8 {
    1
}

const fn default_template_memory_mib() -> u32 {
    512
}

const fn default_template_true() -> bool {
    true
}

fn default_template_arch() -> String {
    match std::env::consts::ARCH {
        "aarch64" => "arm64".to_owned(),
        _ => "amd64".to_owned(),
    }
}

/// Declarative `Dockerfile` source routed automatically through
/// `PureBuildEngine::Buildkit` inside an isolated ephemeral microVM
/// (ADR-024 Phase 4).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DockerfileBuildSpec {
    /// Inline `Dockerfile` content (or relative path inside `context_ref` when
    /// `context_ref` is provided and `content` is empty).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content: String,
    /// Optional content-addressed build context (`cas://<sha256>` tar/dir)
    /// uploaded in Phase 1 (`Waiting -> Uploading`), or an absolute local path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_ref: Option<String>,
    /// Optional multi-stage target stage (`--opt target=<stage>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_stage: Option<String>,
    /// Optional standard Dockerfile build arguments (`--opt build-arg:K=V`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub build_args: BTreeMap<String, String>,
}

/// Declarative specification for building or registering a sandbox template.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TemplateSpec {
    /// Base image source: OCI reference (`python:3.12-slim`, `ghcr.io/org/img:tag`,
    /// `oci-layout:///path`), content-addressed blob (`cas://<sha256>`), or local
    /// `.ext4` path (`/rootfs.ext4`). May be omitted when `base_template_id` is set.
    #[serde(default)]
    pub base_image: String,
    /// Optional parent `Ready` template ID (or alias) in the same tenant to CoW-fork
    /// from for incremental baking instead of unpacking a cold OCI rootfs (Issue #123).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_template_id: Option<String>,
    /// Optional target [`IsolationClass`] for this template (defaults to `MicroVm`
    /// for cold builds, or inherits from `base_template_id` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation_class: Option<IsolationClass>,
    /// Ordered build steps run inside the isolated build VM.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<TemplateBuildStep>,
    #[serde(default = "default_template_vcpu")]
    pub vcpu_count: u8,
    #[serde(default = "default_template_memory_mib")]
    pub memory_mib: u32,
    /// Optional explicit ext4 rootfs size in MiB (auto-sized with headroom when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_size_mib: Option<u32>,
    /// Target Linux CPU architecture (`amd64` or `arm64`).
    #[serde(default = "default_template_arch")]
    pub arch: String,
    /// Worker pool responsible for building and hosting this template.
    #[serde(
        default = "default_pool_id",
        skip_serializing_if = "is_default_pool_id"
    )]
    pub pool: String,
    /// Build-time-only L7 egress allowlist (e.g. `pypi.org`, `registry.npmjs.org`).
    /// Never inherited by sandboxes launched from this template.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_network_allowed_hosts: Vec<String>,
    /// Optional host-side secret reference (`env://...` or `file://...`) for
    /// private OCI registry authentication. Plaintext credentials are rejected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_auth_ref: Option<String>,
    /// Whether to boot a build VM and commit a Golden Snapshot for sub-50ms clone launches.
    #[serde(default = "default_template_true")]
    pub bake_snapshot: bool,
    /// Optional named `RuntimeProfile` used for default VMM flags when launching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Optional default pluggable harness reference inherited by sandboxes
    /// launched from this template (`id`, `id@version`, `cas://...`, or `oci://...`, ADR-020).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    /// When `true`, the control plane automatically replicates this template's
    /// base rootfs and Golden Snapshot to its top CHBL Home nodes upon build
    /// completion and on pool scale-out (zero warm VM RAM overhead).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_prewarm: bool,
    /// Optional explicit CHBL Home replica count (`1..=64`) for automatic
    /// artifact cache pre-warming. When omitted, cold templates stay on Home #1
    /// and hot templates scale dynamically up to 3 Home nodes by launch heat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prewarm_replicas: Option<u32>,
    /// Optional NVIDIA GPU slot count attached during template build / GPU Golden
    /// Snapshot baking (`0` = CPU-only template; #93).
    #[serde(default, skip_serializing_if = "crate::is_zero_u8")]
    pub gpu_count: u8,
    /// Optional `Dockerfile` build source routed automatically through
    /// `PureBuildEngine::Buildkit` inside an isolated microVM (ADR-024 Phase 4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dockerfile: Option<DockerfileBuildSpec>,
}

impl TemplateSpec {
    /// Returns the effective target [`IsolationClass`] for this template spec
    /// (defaulting to [`IsolationClass::MicroVm`] when omitted).
    #[must_use]
    pub fn effective_isolation_class(&self) -> IsolationClass {
        self.isolation_class.unwrap_or(IsolationClass::MicroVm)
    }

    /// Returns the effective build execution engine (`Buildkit` whenever
    /// [`Self::dockerfile`] is specified, otherwise `NativeSteps`, ADR-024 §3).
    #[must_use]
    pub const fn effective_build_engine(&self) -> PureBuildEngine {
        if self.dockerfile.is_some() {
            PureBuildEngine::Buildkit
        } else {
            PureBuildEngine::NativeSteps
        }
    }

    /// Validates all fields fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when any field is empty, unsafe,
    /// or contains disallowed values.
    #[allow(clippy::too_many_lines)]
    pub fn validate(&self) -> Result<(), ControlError> {
        if let Some(df) = &self.dockerfile {
            if df.content.trim().is_empty() && df.context_ref.is_none() {
                return Err(ControlError::InvalidSpec(
                    "dockerfile build requires non-empty content or context_ref".to_owned(),
                ));
            }
            if df.content.contains('\0') {
                return Err(ControlError::InvalidSpec(
                    "dockerfile content must not contain NUL bytes".to_owned(),
                ));
            }
            if let Some(ctx) = &df.context_ref {
                let valid_ctx = (ctx.starts_with("cas://") || ctx.starts_with('/'))
                    && !ctx.contains('\0')
                    && !ctx.split('/').any(|seg| seg == "..");
                if !valid_ctx {
                    return Err(ControlError::InvalidSpec(format!(
                        "dockerfile context_ref must be cas://<sha256> or a clean absolute path: {ctx:?}"
                    )));
                }
            }
            if let Some(stage) = &df.target_stage
                && (stage.trim().is_empty()
                    || stage
                        .bytes()
                        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()))
            {
                return Err(ControlError::InvalidSpec(format!(
                    "invalid dockerfile target_stage: {stage:?}"
                )));
            }
            for (k, v) in &df.build_args {
                if k.trim().is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
                    return Err(ControlError::InvalidSpec(format!(
                        "invalid dockerfile build_arg key/value: {k:?}"
                    )));
                }
            }
        } else if let Some(base_id) = &self.base_template_id {
            validate_template_id(base_id)?;
            if !self.base_image.is_empty()
                && (self.base_image.trim().is_empty()
                    || self
                        .base_image
                        .bytes()
                        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()))
            {
                return Err(ControlError::InvalidSpec(format!(
                    "invalid template base_image: {:?}",
                    self.base_image
                )));
            }
        } else if self.base_image.trim().is_empty()
            || self
                .base_image
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(ControlError::InvalidSpec(format!(
                "invalid template base_image: {:?}",
                self.base_image
            )));
        }
        if self.vcpu_count == 0 {
            return Err(ControlError::InvalidSpec(
                "template vcpu_count must be > 0".to_owned(),
            ));
        }
        if self.memory_mib < 128 {
            return Err(ControlError::InvalidSpec(
                "template memory_mib must be >= 128".to_owned(),
            ));
        }
        if let Some(disk) = self.disk_size_mib
            && disk < 64
        {
            return Err(ControlError::InvalidSpec(
                "template disk_size_mib must be >= 64".to_owned(),
            ));
        }
        let arch = self.arch.trim().to_ascii_lowercase();
        if !matches!(arch.as_str(), "amd64" | "x86_64" | "arm64" | "aarch64") {
            return Err(ControlError::InvalidSpec(format!(
                "unsupported template arch {:?} (expected amd64 or arm64)",
                self.arch
            )));
        }
        if let Some(auth_ref) = &self.registry_auth_ref
            && !(auth_ref.starts_with("env://") || auth_ref.starts_with("file:///"))
        {
            return Err(ControlError::InvalidSpec(
                "registry_auth_ref must use env://VAR or file:///abs/path (plaintext credentials are forbidden)"
                    .to_owned(),
            ));
        }
        for step in &self.steps {
            match step {
                TemplateBuildStep::Run { cmd, .. } => {
                    if cmd.trim().is_empty() {
                        return Err(ControlError::InvalidSpec(
                            "template run step cmd must not be empty".to_owned(),
                        ));
                    }
                }
                TemplateBuildStep::Workdir { path } => {
                    if !path.starts_with('/') || path.contains('\0') {
                        return Err(ControlError::InvalidSpec(format!(
                            "template workdir must be an absolute path: {path:?}"
                        )));
                    }
                }
                TemplateBuildStep::Copy {
                    dest,
                    content_base64,
                    content_blob_ref,
                    ..
                } => {
                    if !dest.starts_with('/') || dest.contains("..") || dest.contains('\0') {
                        return Err(ControlError::InvalidSpec(format!(
                            "template copy dest must be a clean absolute path: {dest:?}"
                        )));
                    }
                    if let Some(blob_ref) = content_blob_ref.as_deref() {
                        if !content_base64.is_empty() {
                            return Err(ControlError::InvalidSpec(
                                "template copy step must not specify both content_base64 and content_blob_ref"
                                    .to_owned(),
                            ));
                        }
                        let Some(hex) = blob_ref.strip_prefix("blob://") else {
                            return Err(ControlError::InvalidSpec(format!(
                                "template copy content_blob_ref must use blob://<sha256> format: {blob_ref:?}"
                            )));
                        };
                        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return Err(ControlError::InvalidSpec(format!(
                                "template copy content_blob_ref must contain a 64-hex sha256 digest: {blob_ref:?}"
                            )));
                        }
                    }
                }
                TemplateBuildStep::StartCmd { args, .. } => {
                    if args.is_empty() || args[0].trim().is_empty() {
                        return Err(ControlError::InvalidSpec(
                            "template start_cmd args must not be empty".to_owned(),
                        ));
                    }
                }
                TemplateBuildStep::ReadyCmd { cmd, .. } => {
                    if cmd.trim().is_empty() {
                        return Err(ControlError::InvalidSpec(
                            "template ready_cmd must not be empty".to_owned(),
                        ));
                    }
                }
                TemplateBuildStep::Env { vars } => {
                    if vars.keys().any(|k| k.trim().is_empty() || k.contains('=')) {
                        return Err(ControlError::InvalidSpec(
                            "template env step contains invalid variable name".to_owned(),
                        ));
                    }
                }
            }
        }
        if let Some(harness) = &self.harness {
            crate::validate_harness_ref(harness)?;
        }
        if let Some(replicas) = self.prewarm_replicas
            && (replicas == 0 || replicas > 64)
        {
            return Err(ControlError::InvalidSpec(format!(
                "template prewarm_replicas must be in 1..=64 (got {replicas})"
            )));
        }
        Ok(())
    }
}

/// Default TTL before an unstarted Phase 1 (`Waiting` / `Uploading`) build
/// allocation is reaped as `Cancelled` (`INV-L10`, ADR-024).
pub const DEFAULT_BUILD_ORPHAN_TTL_MS: u64 = 15 * 60 * 1_000;

/// Default worker lease duration granted when a builder node claims a `Queued`
/// build (`INV-S23`, `INV-L10`, ADR-024).
pub const DEFAULT_BUILD_WORKER_LEASE_MS: u64 = 10 * 60 * 1_000;

/// Maximum number of terminal historical builds retained inline on a
/// [`TemplateRecord`] (active builds and `active_build_id` are never evicted).
pub const MAX_RETAINED_TEMPLATE_BUILDS: usize = 32;

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_default_build_engine(engine: &PureBuildEngine) -> bool {
    matches!(engine, PureBuildEngine::NativeSteps)
}

/// Input parameters for allocating a two-phase [`TemplateBuildRecord`] (ADR-024).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CreateTemplateBuildInput {
    pub tenant: String,
    pub template_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    pub spec: TemplateSpec,
    #[serde(default, skip_serializing_if = "is_default_build_engine")]
    pub engine: PureBuildEngine,
    /// When `false` (Phase 1 two-phase API), the build starts in `Waiting` and
    /// requires an explicit `start` call before workers can claim it. When
    /// `true` (legacy one-shot `POST /v1/templates`), it immediately transitions
    /// `Waiting -> Queued`.
    #[serde(default)]
    pub auto_start: bool,
    /// Optional explicit orphan TTL in milliseconds for unstarted `Waiting` builds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orphan_ttl_ms: Option<u64>,
    /// Optional caller-supplied `build_id` (validated & auto-generated if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
}

/// Immutable per-attempt build record for the two-phase `Template/Build`
/// protocol (ADR-024, `INV-S23`, `INV-L10`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TemplateBuildRecord {
    pub build_id: String,
    pub tenant: String,
    pub template_id: String,
    pub version: u64,
    #[serde(default, skip_serializing_if = "is_default_build_engine")]
    pub engine: PureBuildEngine,
    pub phase: PureTemplateBuildPhase,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub build_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_template_id: Option<String>,
    pub spec: TemplateSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_builder_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_expires_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orphan_expires_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_oci_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs_chunk_index_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_rootfs_digest: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub artifacts_by_format: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_snapshot: Option<GoldenSnapshotRef>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub golden_snapshots_by_compat: BTreeMap<String, GoldenSnapshotRef>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_key: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_logs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub created_unix_ms: u64,
    pub updated_unix_ms: u64,
}

impl TemplateBuildRecord {
    /// Returns the normalized pool name owning this build.
    #[must_use]
    pub fn pool(&self) -> &str {
        normalize_pool_id(&self.spec.pool)
    }

    /// Returns the parent template identifier when this build is incremental.
    #[must_use]
    pub fn effective_base_template_id(&self) -> Option<&str> {
        self.base_template_id
            .as_deref()
            .or(self.spec.base_template_id.as_deref())
            .filter(|s| !s.is_empty())
    }
}

/// Durable template record managed by the control plane across all repository
/// backends (PostgreSQL, SQLite, LSM, `FileStore`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TemplateRecord {
    pub tenant: String,
    pub template_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    pub version: u64,
    pub status: TemplateStatus,
    /// Active live two-phase build identifier serving sandbox launches (`INV-S23`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_build_id: Option<String>,
    /// Active live serving version (`None` until the first `Ready` version exists).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_version: Option<u64>,
    /// Strictly monotonic next version allocated to new builds (`INV-S23`).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub next_build_version: u64,
    /// Two-phase build attempts associated with this template (ADR-024).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub builds: Vec<TemplateBuildRecord>,
    /// Resolved canonical parent template ID when incrementally baked from an
    /// existing `Ready` template via `CoW` fork (Issue #123).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_template_id: Option<String>,
    pub spec: TemplateSpec,
    /// Pinned OCI manifest digest (`sha256:...`) resolved during build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_oci_digest: Option<String>,
    /// Content-addressed SHA-256 hex digest of the built `rootfs.ext4` in CAS (`cas://<hex>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_digest: Option<String>,
    /// Optional content-addressed SHA-256 hex digest of the deterministic
    /// read-only `.erofs` rootfs image in CAS (`cas://<hex>`) for L2 `gVisor`
    /// native Sentry EROFS and L1 `crun` kernel EROFS+`fscache` (Issue #91).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs_digest: Option<String>,
    /// Optional SHA-256 hex digest of the 256 KiB seekable zstd chunked blob
    /// backing `RootfsChunkIndex` for lazy on-demand EROFS hydration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs_chunk_index_digest: Option<String>,
    /// Canonical tier-agnostic rootfs digest in CAS (`cas://<hex>`) used to
    /// materialize per-isolation-tier artifacts without re-running build steps (ADR-014).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_rootfs_digest: Option<String>,
    /// Per-artifact-format CAS digest map (e.g. `"ext4"`, `"oci_bundle"`, `"wasm_component"`)
    /// supporting cross-tier `AutoUpgrade` placement (ADR-014).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub artifacts_by_format: BTreeMap<String, String>,
    /// Optional Golden Snapshot reference for sub-50ms clone launches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_snapshot: Option<GoldenSnapshotRef>,
    /// Multi-compatibility Golden Snapshots keyed by `compat_class_id` (ADR-012)
    /// so `v_old` and `v_new` worker cohorts both achieve sub-50ms clone boots
    /// simultaneously during progressive releases without invalidating `v_old`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub golden_snapshots_by_compat: BTreeMap<String, GoldenSnapshotRef>,
    /// Baked vCPU count of `golden_snapshot` (when known) for fast-path shape gating.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_vcpu_count: Option<u8>,
    /// Baked memory size in MiB of `golden_snapshot` (when known) for fast-path shape gating.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_memory_mib: Option<u32>,
    /// Whether `golden_snapshot` was baked with a `virtio-net` TAP NIC (`eth0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_tap_enabled: Option<bool>,
    /// Optional NVIDIA GPU compatibility spec recorded when baking a GPU Golden
    /// Snapshot via `cuda-checkpoint` (#93 / ADR-012).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_gpu_compat: Option<GpuCheckpointCompatSpec>,
    /// Guest init binary path inside rootfs (e.g. `"/sbin/mabox-init"` for OCI-built images).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub init_path: Option<String>,
    /// Extracted OCI runtime defaults (`Env`, `WorkingDir`, `User`, `Entrypoint`, `Cmd`).
    #[serde(default)]
    pub oci_metadata: TemplateOciMetadata,
    /// Deterministic build cache digest covering `base_image` + ordered `steps`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_key: Option<String>,
    /// Worker node currently building this template (when `status == Building`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_builder_node: Option<String>,
    /// Bounded recent build log lines.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_logs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub created_unix_ms: u64,
    pub updated_unix_ms: u64,
}

impl TemplateRecord {
    /// Returns the normalized pool name owning this template.
    #[must_use]
    pub fn pool(&self) -> &str {
        normalize_pool_id(&self.spec.pool)
    }

    /// Returns the currently live serving version if this template has ever
    /// reached `Ready` (either via `active_version` or legacy `status == Ready`).
    #[must_use]
    pub fn effective_active_version(&self) -> Option<u64> {
        self.active_version
            .or_else(|| (self.status == TemplateStatus::Ready).then_some(self.version))
    }

    /// Looks up a two-phase build record by `build_id`.
    #[must_use]
    pub fn get_build(&self, build_id: &str) -> Option<&TemplateBuildRecord> {
        self.builds.iter().find(|b| b.build_id == build_id)
    }

    /// Returns `true` if this template has any queued work claimable by a builder
    /// in `target_pool`.
    #[must_use]
    pub fn has_queued_build_for_pool(&self, target_pool: &str) -> bool {
        if !self.builds.is_empty() {
            return self
                .builds
                .iter()
                .any(|b| b.phase == PureTemplateBuildPhase::Queued && b.pool() == target_pool);
        }
        self.status == TemplateStatus::Pending && self.pool() == target_pool
    }

    /// Returns the count of active non-terminal builds on this template for
    /// tenant quota accounting.
    #[must_use]
    pub fn active_build_count(&self) -> u64 {
        if !self.builds.is_empty() {
            return self
                .builds
                .iter()
                .filter(|b| !b.phase.is_terminal())
                .count() as u64;
        }
        u64::from(matches!(
            self.status,
            TemplateStatus::Pending | TemplateStatus::Building
        ))
    }

    /// Keeps all non-terminal builds plus `active_build_id` and at most
    /// [`MAX_RETAINED_TEMPLATE_BUILDS`] most-recent terminal builds.
    pub fn prune_retained_builds(&mut self) {
        let mut terminal_indices: Vec<usize> = self
            .builds
            .iter()
            .enumerate()
            .filter(|(_, b)| {
                b.phase.is_terminal()
                    && self.active_build_id.as_deref() != Some(b.build_id.as_str())
            })
            .map(|(idx, _)| idx)
            .collect();
        if terminal_indices.len() <= MAX_RETAINED_TEMPLATE_BUILDS {
            return;
        }
        let drop_count = terminal_indices.len() - MAX_RETAINED_TEMPLATE_BUILDS;
        terminal_indices.truncate(drop_count);
        for idx in terminal_indices.into_iter().rev() {
            self.builds.remove(idx);
        }
    }

    /// Returns the parent template identifier if this template was incrementally
    /// derived from a parent template, checking top-level lineage first.
    #[must_use]
    pub fn effective_base_template_id(&self) -> Option<&str> {
        self.base_template_id
            .as_deref()
            .or(self.spec.base_template_id.as_deref())
            .filter(|s| !s.is_empty())
    }

    /// Returns the effective target [`IsolationClass`] for this template.
    #[must_use]
    pub fn effective_isolation_class(&self) -> IsolationClass {
        self.spec.effective_isolation_class()
    }

    /// Returns `true` if this template has at least one materialized base
    /// artifact (`golden_snapshot`, `rootfs_digest`, `canonical_rootfs_digest`,
    /// `erofs_digest`, or `cas://` / local rootfs path) suitable for `CoW` forking.
    #[must_use]
    pub fn has_materialized_base_artifact(&self) -> bool {
        self.golden_snapshot.is_some()
            || !self.golden_snapshots_by_compat.is_empty()
            || self.rootfs_digest.as_deref().is_some_and(|d| !d.is_empty())
            || self
                .canonical_rootfs_digest
                .as_deref()
                .is_some_and(|d| !d.is_empty())
            || self.effective_erofs_digest().is_some()
            || self.spec.base_image.starts_with('/')
            || self.spec.base_image.starts_with("cas://")
    }

    /// Returns the `cas://<sha256>` rootfs reference when built into CAS.
    #[must_use]
    pub fn cas_rootfs_ref(&self) -> Option<String> {
        self.rootfs_digest
            .as_deref()
            .filter(|d| !d.is_empty())
            .map(|d| format!("cas://{d}"))
    }

    /// Returns the committed local container image reference when a container
    /// template was built with `bake_snapshot = false` (`--no-snapshot`).
    #[must_use]
    pub fn container_image_ref(&self) -> Option<&str> {
        self.artifacts_by_format
            .get("container_image")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
    }

    /// Returns the SHA-256 hex digest of this template's read-only `.erofs`
    /// artifact, checking [`Self::erofs_digest`] first and falling back to
    /// `artifacts_by_format["erofs"]`.
    #[must_use]
    pub fn effective_erofs_digest(&self) -> Option<&str> {
        self.erofs_digest
            .as_deref()
            .filter(|d| !d.is_empty())
            .or_else(|| {
                self.artifacts_by_format
                    .get("erofs")
                    .map(String::as_str)
                    .filter(|d| !d.is_empty())
            })
    }

    /// Returns the `cas://<sha256>` EROFS rootfs reference when published.
    #[must_use]
    pub fn cas_erofs_ref(&self) -> Option<String> {
        self.effective_erofs_digest().map(|d| format!("cas://{d}"))
    }

    /// Backfills a lazily materialized format digest (such as `"erofs"` converted
    /// on demand from an L3 `"ext4"` template) into [`Self::artifacts_by_format`]
    /// and mirrors `"erofs"` into [`Self::erofs_digest`].
    pub fn record_materialized_format(&mut self, format: &str, digest: &str) {
        let fmt_key = format.trim().to_ascii_lowercase();
        let clean = digest
            .trim()
            .strip_prefix("cas://")
            .unwrap_or(digest.trim());
        if fmt_key.is_empty() || clean.is_empty() {
            return;
        }
        self.artifacts_by_format
            .insert(fmt_key.clone(), clean.to_owned());
        if fmt_key == "erofs" {
            self.erofs_digest = Some(clean.to_owned());
        }
    }

    /// Returns `true` when this template already carries a materialized rootfs
    /// artifact compatible with `target_isolation` (`"erofs"` for L1/L2 container
    /// runtimes, `"ext4"` / `rootfs_digest` for L3/L4 microVM runtimes).
    #[must_use]
    pub fn has_materialized_format_for_isolation(&self, target_isolation: IsolationClass) -> bool {
        match target_isolation {
            IsolationClass::Container | IsolationClass::UserKernel => {
                self.effective_erofs_digest().is_some()
            }
            IsolationClass::MicroVm => {
                self.artifacts_by_format
                    .get("ext4")
                    .is_some_and(|d| !d.is_empty())
                    || self.rootfs_digest.as_deref().is_some_and(|d| !d.is_empty())
            }
            _ => false,
        }
    }

    /// Returns the primary canonical cache-affinity key used for CHBL Home-ring
    /// hashing and cache-hit checks (`cp:<src>/<ckpt>` when a Golden Snapshot
    /// exists, otherwise `cas:<sha256>`).
    #[must_use]
    pub fn primary_affinity_key(&self, compat_class_id: Option<&str>) -> Option<String> {
        if let Some(golden) = self.golden_snapshot_for_compat(compat_class_id) {
            return Some(crate::format_checkpoint_affinity_key(
                &golden.source_sandbox,
                &golden.checkpoint_id,
            ));
        }
        self.rootfs_digest
            .as_deref()
            .and_then(crate::format_cas_affinity_key)
    }

    /// Returns all canonical cache-affinity keys (`cp:...`, `cas:...`) owned by
    /// this template in priority order.
    #[must_use]
    pub fn affinity_keys(&self, compat_class_id: Option<&str>) -> Vec<String> {
        let mut keys = Vec::new();
        if let Some(golden) = self.golden_snapshot_for_compat(compat_class_id) {
            keys.push(crate::format_checkpoint_affinity_key(
                &golden.source_sandbox,
                &golden.checkpoint_id,
            ));
        }
        if let Some(cas) = self
            .rootfs_digest
            .as_deref()
            .and_then(crate::format_cas_affinity_key)
        {
            keys.push(cas);
        }
        if let Some(erofs_cas) = self
            .effective_erofs_digest()
            .and_then(crate::format_cas_affinity_key)
            && !keys.contains(&erofs_cas)
        {
            keys.push(erofs_cas);
        }
        keys
    }

    /// Resolves the best Golden Snapshot matching `compat_class_id`, falling
    /// back to the legacy `golden_snapshot` when `compat_class_id` is omitted.
    #[must_use]
    pub fn golden_snapshot_for_compat(
        &self,
        compat_class_id: Option<&str>,
    ) -> Option<&GoldenSnapshotRef> {
        if let Some(cid) = compat_class_id.filter(|s| !s.is_empty()) {
            return self.golden_snapshots_by_compat.get(cid);
        }
        self.golden_snapshot.as_ref()
    }

    /// Resolves a Golden Snapshot compatible with a sandbox launch request's
    /// hardware shape (`vcpu_count`, `memory_mib`), networking mode (`tap_enabled`),
    /// and optional runtime compatibility class (`compat_class_id`). Returns `None`
    /// on any mismatch so the launcher cleanly falls back to cold kernel boot.
    #[must_use]
    pub fn golden_snapshot_for_launch(
        &self,
        requested_vcpu: u8,
        requested_memory_mib: u32,
        compat_class_id: Option<&str>,
        requested_tap_enabled: bool,
    ) -> Option<&GoldenSnapshotRef> {
        if self
            .golden_vcpu_count
            .is_some_and(|baked| baked != requested_vcpu)
        {
            return None;
        }
        if self
            .golden_memory_mib
            .is_some_and(|baked| baked != requested_memory_mib)
        {
            return None;
        }
        if self
            .golden_tap_enabled
            .is_some_and(|baked| baked != requested_tap_enabled)
        {
            return None;
        }
        self.golden_snapshot_for_compat(compat_class_id)
    }

    /// Computes merged default environment variables (OCI image `Env` overlaid
    /// by explicit `TemplateBuildStep::Env` steps in declaration order).
    #[must_use]
    pub fn effective_env(&self) -> BTreeMap<String, String> {
        let mut env = self.oci_metadata.env.clone();
        for step in &self.spec.steps {
            if let TemplateBuildStep::Env { vars } = step {
                for (k, v) in vars {
                    env.insert(k.clone(), v.clone());
                }
            }
        }
        env
    }

    /// Computes effective default working directory (last `Workdir` step or OCI `WorkingDir`).
    #[must_use]
    pub fn effective_workdir(&self) -> Option<String> {
        let mut workdir = self.oci_metadata.working_dir.clone();
        for step in &self.spec.steps {
            if let TemplateBuildStep::Workdir { path } = step {
                workdir = Some(path.clone());
            }
        }
        workdir
    }
}

/// Resolved parent `Ready` template artifacts delivered to a worker node for
/// incremental CoW-forked baking (Issue #123).
///
/// Structurally omits parent `build_network_allowed_hosts` and
/// `registry_auth_ref` so build-time parent credentials and egress allowlists
/// can NEVER leak into derived incremental builds or runtime sandboxes (ADR-011).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResolvedParentTemplate {
    pub template_id: String,
    pub version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_oci_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs_digest: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub artifacts_by_format: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_snapshot: Option<GoldenSnapshotRef>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub golden_snapshots_by_compat: BTreeMap<String, GoldenSnapshotRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub init_path: Option<String>,
    #[serde(default)]
    pub oci_metadata: TemplateOciMetadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_key: Option<String>,
}

impl ResolvedParentTemplate {
    /// Projects a `Ready` parent [`TemplateRecord`] into a build-safe
    /// [`ResolvedParentTemplate`] carrying only materialized artifacts and
    /// effective runtime metadata (never parent build credentials or egress).
    #[must_use]
    pub fn from_record(parent: &TemplateRecord) -> Self {
        let mut oci_metadata = parent.oci_metadata.clone();
        oci_metadata.env = parent.effective_env();
        oci_metadata.working_dir = parent.effective_workdir();
        Self {
            template_id: parent.template_id.clone(),
            version: parent.version,
            resolved_oci_digest: parent.resolved_oci_digest.clone(),
            rootfs_digest: parent
                .rootfs_digest
                .clone()
                .or_else(|| parent.canonical_rootfs_digest.clone()),
            erofs_digest: parent.effective_erofs_digest().map(str::to_owned),
            artifacts_by_format: parent.artifacts_by_format.clone(),
            golden_snapshot: parent.golden_snapshot.clone(),
            golden_snapshots_by_compat: parent.golden_snapshots_by_compat.clone(),
            init_path: parent.init_path.clone(),
            oci_metadata,
            cache_key: parent.cache_key.clone(),
        }
    }

    /// Resolves the best parent Golden Snapshot matching `compat_class_id`,
    /// falling back to the primary `golden_snapshot` for disk-only `CoW` fork.
    #[must_use]
    pub fn golden_snapshot_for_compat(
        &self,
        compat_class_id: Option<&str>,
    ) -> Option<&GoldenSnapshotRef> {
        if let Some(cid) = compat_class_id.filter(|s| !s.is_empty())
            && let Some(matched) = self.golden_snapshots_by_compat.get(cid)
        {
            return Some(matched);
        }
        self.golden_snapshot.as_ref()
    }
}

/// Template build assignment returned to a polling worker node via `/v1/node/poll`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeTemplateBuildDispatch {
    pub tenant: String,
    pub template_id: String,
    pub version: u64,
    /// Two-phase build identifier when dispatched from `TemplateRecord::builds` (ADR-024).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    /// Monotonic worker claim epoch for stale-callback fencing (`INV-S23`).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub build_epoch: u64,
    pub spec: TemplateSpec,
    /// Resolved parent `Ready` template artifacts when `spec.base_template_id` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<ResolvedParentTemplate>,
}

/// Background artifact cache pre-warm instruction delivered to a worker node
/// on `/v1/node/poll` (targets CHBL Home nodes without spawning warm VMs).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeArtifactPrewarmDispatch {
    pub tenant: String,
    pub template_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_digest: Option<String>,
    /// Optional allowlisted POSIX `.ext4` rootfs path to pre-stage into the
    /// worker's local read cache / cross-FS fallback cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_path: Option<String>,
    /// Optional remote OCI image reference (`python:3.12-slim`, `nvcr.io/...`)
    /// to pre-pull into `crun` / `gVisor` / `Isolate` local OCI caches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_image_ref: Option<String>,
    /// Optional canonical CHBL placement affinity key (`affinity:...`, `path:...`,
    /// `cas:...`, `oci:...`, or `cp:...`) reported in `cached_artifacts` once warm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affinity_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_snapshot: Option<GoldenSnapshotRef>,
    /// Optional same-pool peer advertise URLs for OSS-free peer pre-warming.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer_hints: Vec<String>,
    /// When `true`, materialize Golden Snapshot guest memory from compact
    /// seekable chunks into local Hot cache for zero-copy `file_map_private`.
    #[serde(default = "default_template_true")]
    pub include_memory: bool,
    /// Human-readable trigger reason (`"explicit_api"`, `"batch_prewarm"`,
    /// `"auto_hot_heat"`, `"auto_prewarm"`, `"node_scale_out"`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

/// Build progress or completion event reported by a worker to `POST /v1/templates/event`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TemplateBuildEvent {
    pub tenant: String,
    pub template_id: String,
    pub version: u64,
    /// Optional two-phase build identifier (ADR-024).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    /// Optional monotonic worker claim epoch (`INV-S23`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_epoch: Option<u64>,
    /// Optional fine-grained two-phase build phase (e.g. `Publishing`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<PureTemplateBuildPhase>,
    pub node_id: String,
    pub status: TemplateStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_oci_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs_chunk_index_digest: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub artifacts_by_format: BTreeMap<String, String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_metadata: Option<TemplateOciMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_key: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub at_unix_ms: u64,
}

/// Validates a template identifier or alias.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when the name is empty, too long, or
/// contains unsafe characters.
pub fn validate_template_id(name: &str) -> Result<(), ControlError> {
    if name.is_empty()
        || name.len() > 128
        || name.starts_with('-')
        || name.starts_with('.')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ControlError::InvalidSpec(format!(
            "invalid template id {name:?}: expected 1..=128 ASCII [A-Za-z0-9._-] not starting with '-' or '.'"
        )));
    }
    Ok(())
}

/// Maximum allowed parent lineage chain depth for incremental templates.
pub const MAX_TEMPLATE_LINEAGE_DEPTH: usize = 64;

/// Resolves and validates an incremental template's `base_template_id` lineage
/// fail-closed against `tenant_templates` by delegating to the pure FVDD guards
/// in [`mabox_core::fsm::rollout`].
///
/// When `require_ready_parent` is `true` (used for `Pending` builds and
/// `POST /v1/templates`), the parent MUST exist in the exact same tenant, be in
/// `Ready` state, have a materialized base artifact, and match normalized CPU
/// architecture and target [`IsolationClass`]. Self-references and lineage
/// cycles are ALWAYS rejected.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] or [`ControlError::InvalidNodeState`]
/// on any validation failure.
#[allow(clippy::too_many_lines)]
pub fn resolve_and_validate_incremental_parent<'a>(
    child: &TemplateRecord,
    tenant_templates: &'a [TemplateRecord],
    require_ready_parent: bool,
) -> Result<Option<&'a TemplateRecord>, ControlError> {
    let Some(base_ref) = child.effective_base_template_id() else {
        return Ok(None);
    };
    validate_template_id(base_ref)?;
    if base_ref == child.template_id || child.alias.as_deref() == Some(base_ref) {
        return Err(ControlError::InvalidSpec(format!(
            "template {} cannot reference itself as base_template_id",
            child.template_id
        )));
    }

    let parent = tenant_templates
        .iter()
        .find(|t| t.tenant == child.tenant && t.template_id == base_ref)
        .or_else(|| {
            tenant_templates
                .iter()
                .find(|t| t.tenant == child.tenant && t.alias.as_deref() == Some(base_ref))
        });

    let Some(parent) = parent else {
        if require_ready_parent {
            return Err(ControlError::InvalidSpec(format!(
                "base template {base_ref} not found in tenant {}",
                child.tenant
            )));
        }
        return Ok(None);
    };

    let parent_iso = parent.effective_isolation_class();
    let child_iso = child.spec.isolation_class.unwrap_or(parent_iso);

    if require_ready_parent {
        if let Err(err) = validate_incremental_template_parent(
            &child.tenant,
            &child.template_id,
            child.alias.as_deref(),
            &child.spec.arch,
            child_iso,
            &parent.tenant,
            &parent.template_id,
            parent.status.as_fsm_status(),
            &parent.spec.arch,
            parent_iso,
        ) {
            return Err(match err {
                IncrementalTemplateParentError::CrossTenantParent
                | IncrementalTemplateParentError::ParentNotFound => {
                    ControlError::InvalidSpec(format!(
                        "base template {base_ref} not found in tenant {}",
                        child.tenant
                    ))
                }
                IncrementalTemplateParentError::SelfReference => {
                    ControlError::InvalidSpec(format!(
                        "template {} cannot reference itself as base_template_id",
                        child.template_id
                    ))
                }
                IncrementalTemplateParentError::ParentNotReady => {
                    ControlError::InvalidNodeState(format!(
                        "base template {} is not ready (status={})",
                        parent.template_id,
                        parent.status.as_str()
                    ))
                }
                IncrementalTemplateParentError::IncompatibleArch => {
                    ControlError::InvalidSpec(format!(
                        "base template {} arch {:?} is incompatible with target arch {:?}",
                        parent.template_id, parent.spec.arch, child.spec.arch
                    ))
                }
                IncrementalTemplateParentError::IncompatibleIsolationClass => {
                    ControlError::InvalidSpec(format!(
                        "base template {} isolation_class {} is incompatible with target isolation_class {}",
                        parent.template_id,
                        parent_iso.as_str(),
                        child_iso.as_str()
                    ))
                }
                IncrementalTemplateParentError::CycleDetected => {
                    ControlError::InvalidSpec(format!(
                        "template {} base_template_id {} creates a lineage cycle",
                        child.template_id, parent.template_id
                    ))
                }
            });
        }
        if !parent.has_materialized_base_artifact() {
            return Err(ControlError::InvalidSpec(format!(
                "base template {} has no materialized rootfs or golden snapshot artifact to fork from",
                parent.template_id
            )));
        }
    } else if parent.template_id == child.template_id
        || child.alias.as_deref() == Some(parent.template_id.as_str())
    {
        return Err(ControlError::InvalidSpec(format!(
            "template {} cannot reference itself as base_template_id",
            child.template_id
        )));
    }

    let mut parent_edges: BTreeMap<&str, &str> = BTreeMap::new();
    for tmpl in tenant_templates {
        if tmpl.tenant == child.tenant
            && let Some(p_id) = tmpl.effective_base_template_id()
        {
            parent_edges.insert(tmpl.template_id.as_str(), p_id);
        }
    }
    if let Err(err) = check_template_lineage_acyclic(
        &child.template_id,
        &parent.template_id,
        &parent_edges,
        MAX_TEMPLATE_LINEAGE_DEPTH,
    ) {
        return Err(match err {
            IncrementalTemplateParentError::SelfReference => ControlError::InvalidSpec(format!(
                "template {} cannot reference itself as base_template_id",
                child.template_id
            )),
            _ => ControlError::InvalidSpec(format!(
                "template {} base_template_id {} creates a lineage cycle",
                child.template_id, parent.template_id
            )),
        });
    }

    Ok(Some(parent))
}

/// Normalizes an incremental child [`TemplateRecord`] against its validated
/// parent: pins canonical `base_template_id`, inherits omitted `isolation_class`,
/// and populates empty `base_image` from the parent's CAS rootfs or base image.
pub fn normalize_template_record_with_parent(record: &mut TemplateRecord, parent: &TemplateRecord) {
    record.base_template_id = Some(parent.template_id.clone());
    record.spec.base_template_id = Some(parent.template_id.clone());
    if record.spec.isolation_class.is_none() {
        record.spec.isolation_class = parent.spec.isolation_class;
    }
    if record.spec.base_image.trim().is_empty() {
        record.spec.base_image = parent
            .cas_rootfs_ref()
            .unwrap_or_else(|| parent.spec.base_image.clone());
    }
}

/// Fails closed when deleting `target_template_id` in `tenant` would invalidate
/// an active (`Pending`/`Building` or two-phase `Queued`/`Building`/`Publishing`)
/// incremental template build referencing it (`INV-S23`, `INV-L10`).
///
/// # Errors
///
/// Returns [`ControlError::InvalidNodeState`] describing the active incremental
/// build pin (mapped to HTTP `409 Conflict`).
pub fn check_template_delete_safety(
    tenant: &str,
    target_template_id: &str,
    tenant_templates: &[TemplateRecord],
) -> Result<(), ControlError> {
    for child in tenant_templates {
        if child.tenant != tenant {
            continue;
        }
        if let Some(pinned_build) = child.builds.iter().find(|b| {
            b.phase.holds_gc_pins() && b.effective_base_template_id() == Some(target_template_id)
        }) {
            return Err(ControlError::InvalidNodeState(format!(
                "template {tenant}/{target_template_id} is pinned by active incremental build {}/{} (phase={})",
                child.template_id,
                pinned_build.build_id,
                pinned_build.phase.as_str()
            )));
        }
        if child.builds.is_empty()
            && is_template_pinned_by_active_incremental_build(
                target_template_id,
                child.effective_base_template_id(),
                child.status.as_fsm_status(),
            )
        {
            return Err(ControlError::InvalidNodeState(format!(
                "template {tenant}/{target_template_id} is pinned by active incremental build {} (status={})",
                child.template_id,
                child.status.as_str()
            )));
        }
    }
    Ok(())
}

/// Validates a two-phase template build identifier.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when `build_id` is empty, too long, or
/// contains unsafe characters.
pub fn validate_build_id(build_id: &str) -> Result<(), ControlError> {
    validate_template_id(build_id).map_err(|_| {
        ControlError::InvalidSpec(format!(
            "invalid build id {build_id:?}: expected 1..=128 ASCII [A-Za-z0-9._-] not starting with '-' or '.'"
        ))
    })
}

fn generate_unique_build_id(
    existing_builds: &[TemplateBuildRecord],
    version: u64,
    now_unix_ms: u64,
) -> String {
    let base = format!("bld-v{version}-{now_unix_ms:x}");
    if !existing_builds.iter().any(|b| b.build_id == base) {
        return base;
    }
    let mut seq = 1_u64;
    loop {
        let candidate = format!("{base}-{seq}");
        if !existing_builds.iter().any(|b| b.build_id == candidate) {
            return candidate;
        }
        seq = seq.saturating_add(1);
    }
}

fn project_build_fsm_state(
    record: &TemplateRecord,
    build: &TemplateBuildRecord,
    now_unix_ms: Option<u64>,
) -> TemplateBuildState {
    let active_version = record.effective_active_version().unwrap_or(0);
    let orphan_ttl_expired = matches!(
        build.phase,
        PureTemplateBuildPhase::Waiting | PureTemplateBuildPhase::Uploading
    ) && now_unix_ms.is_some_and(|now| {
        build
            .orphan_expires_unix_ms
            .is_some_and(|expires| now >= expires)
    });
    let lease_expired = build.phase == PureTemplateBuildPhase::Building
        && now_unix_ms.is_some_and(|now| {
            build
                .lease_expires_unix_ms
                .is_some_and(|expires| now >= expires)
        });
    TemplateBuildState {
        phase: Some(build.phase),
        active_version,
        pending_version: build.version,
        build_epoch: build.build_epoch,
        worker_assigned: build.phase.has_active_worker(),
        lease_expired,
        orphan_ttl_expired,
        pins_held: build.phase.holds_gc_pins(),
        artifacts_durable: matches!(
            build.phase,
            PureTemplateBuildPhase::Publishing | PureTemplateBuildPhase::Ready
        ),
    }
}

fn map_fsm_error(err: TemplateBuildFsmError) -> ControlError {
    match err {
        TemplateBuildFsmError::CannotCancelPublishing => ControlError::InvalidNodeState(
            "cannot cancel template build while atomic publication is in progress".to_owned(),
        ),
        other => ControlError::InvalidNodeState(other.to_string()),
    }
}

fn resolve_and_normalize_build_spec(
    tenant: &str,
    template_id: &str,
    alias: Option<&str>,
    spec: &TemplateSpec,
    tenant_templates: &[TemplateRecord],
    now_unix_ms: u64,
) -> Result<(TemplateSpec, Option<String>), ControlError> {
    let mut normalized_spec = spec.clone();
    let mut resolved_parent_id = None;
    if normalized_spec.base_template_id.is_some() {
        let probe = TemplateRecord {
            tenant: tenant.to_owned(),
            template_id: template_id.to_owned(),
            alias: alias.map(str::to_owned),
            version: 1,
            status: TemplateStatus::Pending,
            active_build_id: None,
            active_version: None,
            next_build_version: 2,
            builds: Vec::new(),
            base_template_id: normalized_spec.base_template_id.clone(),
            spec: normalized_spec.clone(),
            resolved_oci_digest: None,
            rootfs_digest: None,
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            canonical_rootfs_digest: None,
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot: None,
            golden_snapshots_by_compat: BTreeMap::new(),
            golden_vcpu_count: None,
            golden_memory_mib: None,
            golden_tap_enabled: None,
            golden_gpu_compat: None,
            init_path: None,
            oci_metadata: TemplateOciMetadata::default(),
            cache_key: None,
            assigned_builder_node: None,
            build_logs: Vec::new(),
            error: None,
            created_unix_ms: now_unix_ms,
            updated_unix_ms: now_unix_ms,
        };
        if let Some(parent) =
            resolve_and_validate_incremental_parent(&probe, tenant_templates, true)?
        {
            resolved_parent_id = Some(parent.template_id.clone());
            normalized_spec.base_template_id = Some(parent.template_id.clone());
            if normalized_spec.isolation_class.is_none() {
                normalized_spec.isolation_class = parent.spec.isolation_class;
            }
            if normalized_spec.base_image.trim().is_empty() {
                normalized_spec.base_image = parent
                    .cas_rootfs_ref()
                    .unwrap_or_else(|| parent.spec.base_image.clone());
            }
        }
    }
    Ok((normalized_spec, resolved_parent_id))
}

/// Allocates a new two-phase [`TemplateBuildRecord`] on a new or existing
/// [`TemplateRecord`] without ever mutating an existing live `Ready` version
/// (`INV-S23`, ADR-024).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] on invalid ids/spec/lineage or
/// [`ControlError::InvalidNodeState`] when FSM invariants reject allocation.
#[allow(clippy::too_many_lines)]
pub fn allocate_template_build_on_record(
    existing: Option<&TemplateRecord>,
    input: &CreateTemplateBuildInput,
    tenant_templates: &[TemplateRecord],
    now_unix_ms: u64,
) -> Result<(TemplateRecord, TemplateBuildRecord), ControlError> {
    validate_template_id(&input.template_id)?;
    if let Some(alias) = &input.alias {
        validate_template_id(alias)?;
    }
    if let Some(bid) = &input.build_id {
        validate_build_id(bid)?;
    }
    input.spec.validate()?;

    let alias_for_probe = input
        .alias
        .as_deref()
        .or_else(|| existing.and_then(|e| e.alias.as_deref()));
    let (normalized_spec, resolved_parent_id) = resolve_and_normalize_build_spec(
        &input.tenant,
        &input.template_id,
        alias_for_probe,
        &input.spec,
        tenant_templates,
        now_unix_ms,
    )?;

    let mut record = if let Some(prev) = existing {
        let mut cloned = prev.clone();
        if cloned.active_version.is_none() && cloned.status == TemplateStatus::Ready {
            cloned.active_version = Some(cloned.version);
        }
        if let Some(alias) = &input.alias {
            cloned.alias = Some(alias.clone());
        }
        cloned
    } else {
        TemplateRecord {
            tenant: input.tenant.clone(),
            template_id: input.template_id.clone(),
            alias: input.alias.clone(),
            version: 1,
            status: TemplateStatus::Pending,
            active_build_id: None,
            active_version: None,
            next_build_version: 1,
            builds: Vec::new(),
            base_template_id: resolved_parent_id.clone(),
            spec: normalized_spec.clone(),
            resolved_oci_digest: None,
            rootfs_digest: None,
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            canonical_rootfs_digest: None,
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot: None,
            golden_snapshots_by_compat: BTreeMap::new(),
            golden_vcpu_count: None,
            golden_memory_mib: None,
            golden_tap_enabled: None,
            golden_gpu_compat: None,
            init_path: None,
            oci_metadata: TemplateOciMetadata::default(),
            cache_key: None,
            assigned_builder_node: None,
            build_logs: Vec::new(),
            error: None,
            created_unix_ms: now_unix_ms,
            updated_unix_ms: now_unix_ms,
        }
    };

    let max_existing_build_ver = record.builds.iter().map(|b| b.version).max().unwrap_or(0);
    let active_version = record.effective_active_version().unwrap_or(0);
    let floor_next = if existing.is_some() {
        record
            .version
            .max(active_version)
            .max(max_existing_build_ver)
            .saturating_add(1)
    } else {
        1
    };
    let next_version = record.next_build_version.max(floor_next).max(1);
    record.next_build_version = next_version.saturating_add(1);

    let build_id = if let Some(custom_id) = &input.build_id {
        if record.builds.iter().any(|b| b.build_id == *custom_id) {
            return Err(ControlError::InvalidNodeState(format!(
                "template build {}/{}/{custom_id} already exists",
                input.tenant, input.template_id
            )));
        }
        custom_id.clone()
    } else {
        generate_unique_build_id(&record.builds, next_version, now_unix_ms)
    };

    let fsm_initial = TemplateBuildState::new(active_version);
    let allocated = TemplateBuildFsm::step(
        &fsm_initial,
        &FsmTemplateBuildEvent::Allocate { next_version },
    )
    .map_err(map_fsm_error)?
    .state;
    TemplateBuildFsm::check_invariants(&allocated).map_err(|msg| {
        ControlError::InvalidNodeState(format!("template build FSM invariant violation: {msg}"))
    })?;

    let final_fsm = if input.auto_start {
        let queued = TemplateBuildFsm::step(&allocated, &FsmTemplateBuildEvent::Enqueue)
            .map_err(map_fsm_error)?
            .state;
        TemplateBuildFsm::check_invariants(&queued).map_err(|msg| {
            ControlError::InvalidNodeState(format!("template build FSM invariant violation: {msg}"))
        })?;
        queued
    } else {
        allocated
    };

    let phase = final_fsm.phase.unwrap_or(PureTemplateBuildPhase::Waiting);
    let orphan_expires_unix_ms = if phase == PureTemplateBuildPhase::Waiting {
        let ttl = input
            .orphan_ttl_ms
            .unwrap_or(DEFAULT_BUILD_ORPHAN_TTL_MS)
            .max(1);
        Some(now_unix_ms.saturating_add(ttl))
    } else {
        None
    };

    let build = TemplateBuildRecord {
        build_id,
        tenant: record.tenant.clone(),
        template_id: record.template_id.clone(),
        version: next_version,
        engine: if input.spec.dockerfile.is_some() {
            PureBuildEngine::Buildkit
        } else {
            input.engine
        },
        phase,
        build_epoch: 0,
        base_template_id: resolved_parent_id.clone(),
        spec: normalized_spec.clone(),
        assigned_builder_node: None,
        lease_expires_unix_ms: None,
        orphan_expires_unix_ms,
        resolved_oci_digest: None,
        rootfs_digest: None,
        erofs_digest: None,
        erofs_chunk_index_digest: None,
        canonical_rootfs_digest: None,
        artifacts_by_format: BTreeMap::new(),
        golden_snapshot: None,
        golden_snapshots_by_compat: BTreeMap::new(),
        golden_vcpu_count: None,
        golden_memory_mib: None,
        golden_tap_enabled: None,
        golden_gpu_compat: None,
        init_path: None,
        oci_metadata: TemplateOciMetadata::default(),
        cache_key: None,
        build_logs: Vec::new(),
        error: None,
        created_unix_ms: now_unix_ms,
        updated_unix_ms: now_unix_ms,
    };

    // If this template has NEVER had a live Ready version, mirror the latest
    // attempt metadata onto the top-level shell for legacy `GET /v1/templates/{id}`
    // compatibility. When a live Ready version exists, NEVER touch its live
    // status, version, spec, or artifacts (`INV-S23`).
    if record.effective_active_version().is_none() {
        record.version = next_version;
        record.status = TemplateStatus::Pending;
        record.base_template_id = resolved_parent_id;
        record.spec = normalized_spec;
        record.assigned_builder_node = None;
        record.error = None;
        record.updated_unix_ms = now_unix_ms;
    }

    record.builds.push(build.clone());
    record.prune_retained_builds();
    Ok((record, build))
}

/// Phase 2 (`start`): transitions an allocated `Waiting` / `Uploading` build to
/// `Queued`, acquiring parent/step-cache GC pins (`INV-S23`, ADR-024).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] if the build does not exist, or
/// [`ControlError::InvalidNodeState`] if expired, already started/terminal, or
/// if its incremental parent is no longer `Ready`.
pub fn start_template_build_on_record(
    record: &mut TemplateRecord,
    build_id: &str,
    tenant_templates: &[TemplateRecord],
    now_unix_ms: u64,
) -> Result<TemplateBuildRecord, ControlError> {
    let idx = record
        .builds
        .iter()
        .position(|b| b.build_id == build_id)
        .ok_or_else(|| {
            ControlError::InvalidSpec(format!(
                "template build {}/{}/{build_id} not found",
                record.tenant, record.template_id
            ))
        })?;
    let fsm_state = project_build_fsm_state(record, &record.builds[idx], Some(now_unix_ms));
    if fsm_state.orphan_ttl_expired {
        return Err(ControlError::InvalidNodeState(format!(
            "template build {}/{}/{build_id} allocation expired before start",
            record.tenant, record.template_id
        )));
    }
    let next_fsm = TemplateBuildFsm::step(&fsm_state, &FsmTemplateBuildEvent::Enqueue)
        .map_err(map_fsm_error)?
        .state;
    TemplateBuildFsm::check_invariants(&next_fsm).map_err(|msg| {
        ControlError::InvalidNodeState(format!("template build FSM invariant violation: {msg}"))
    })?;

    // Re-validate incremental parent readiness at enqueue time (when GC pins are acquired).
    let (normalized_spec, resolved_parent_id) = resolve_and_normalize_build_spec(
        &record.tenant,
        &record.template_id,
        record.alias.as_deref(),
        &record.builds[idx].spec,
        tenant_templates,
        now_unix_ms,
    )?;

    let build = &mut record.builds[idx];
    build.spec = normalized_spec;
    build.base_template_id = resolved_parent_id;
    build.phase = next_fsm.phase.unwrap_or(PureTemplateBuildPhase::Queued);
    build.orphan_expires_unix_ms = None;
    build.updated_unix_ms = now_unix_ms;
    let out = build.clone();

    if record.effective_active_version().is_none() {
        record.status = TemplateStatus::Pending;
        record.updated_unix_ms = now_unix_ms;
    }
    Ok(out)
}

/// Explicitly cancels a two-phase template build in `Waiting | Uploading | Queued | Building`.
///
/// Rejects `Publishing` builds fail-closed with [`ControlError::InvalidNodeState`]
/// (mapped to HTTP `409 Conflict`, `INV-S23`), and NEVER mutates an existing live
/// `Ready` template version.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when `build_id` is not found, or
/// [`ControlError::InvalidNodeState`] when the build is `Publishing`, `Ready`, or `Failed`.
pub fn cancel_template_build_on_record(
    record: &mut TemplateRecord,
    build_id: &str,
    reason: Option<&str>,
    now_unix_ms: u64,
) -> Result<TemplateBuildRecord, ControlError> {
    let idx = record
        .builds
        .iter()
        .position(|b| b.build_id == build_id)
        .ok_or_else(|| {
            ControlError::InvalidSpec(format!(
                "template build {}/{}/{build_id} not found",
                record.tenant, record.template_id
            ))
        })?;
    if record.builds[idx].phase == PureTemplateBuildPhase::Cancelled {
        return Ok(record.builds[idx].clone());
    }
    let fsm_state = project_build_fsm_state(record, &record.builds[idx], None);
    let next_fsm = TemplateBuildFsm::step(&fsm_state, &FsmTemplateBuildEvent::Cancel)
        .map_err(map_fsm_error)?
        .state;
    TemplateBuildFsm::check_invariants(&next_fsm).map_err(|msg| {
        ControlError::InvalidNodeState(format!("template build FSM invariant violation: {msg}"))
    })?;

    let build = &mut record.builds[idx];
    build.phase = next_fsm.phase.unwrap_or(PureTemplateBuildPhase::Cancelled);
    build.assigned_builder_node = None;
    build.lease_expires_unix_ms = None;
    build.orphan_expires_unix_ms = None;
    build.error = Some(
        reason
            .filter(|r| !r.trim().is_empty())
            .unwrap_or("build cancelled by client")
            .to_owned(),
    );
    build.updated_unix_ms = now_unix_ms;
    let out = build.clone();

    if record.effective_active_version().is_none()
        && !record.builds.iter().any(|b| !b.phase.is_terminal())
    {
        record.status = TemplateStatus::Failed;
        record.assigned_builder_node = None;
        record.error.clone_from(&out.error);
        record.updated_unix_ms = now_unix_ms;
    }
    Ok(out)
}

/// Claimed build dispatch details produced by [`claim_queued_template_build_on_record`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimedTemplateBuild {
    pub tenant: String,
    pub template_id: String,
    pub version: u64,
    pub build_id: Option<String>,
    pub build_epoch: u64,
    pub spec: TemplateSpec,
    pub base_template_id: Option<String>,
}

/// Atomically claims the oldest `Queued` two-phase build (or legacy `Pending`
/// template when `record.builds` is empty) matching `pool` for `node_id`.
pub fn claim_queued_template_build_on_record(
    record: &mut TemplateRecord,
    node_id: &str,
    pool: &str,
    now_unix_ms: u64,
    lease_ms: u64,
) -> Option<ClaimedTemplateBuild> {
    let target_pool = normalize_pool_id(pool);
    if !record.builds.is_empty() {
        let idx = record
            .builds
            .iter()
            .position(|b| b.phase == PureTemplateBuildPhase::Queued && b.pool() == target_pool)?;
        let fsm_state = project_build_fsm_state(record, &record.builds[idx], None);
        let next_fsm = TemplateBuildFsm::step(&fsm_state, &FsmTemplateBuildEvent::Claim)
            .ok()?
            .state;
        TemplateBuildFsm::check_invariants(&next_fsm).ok()?;

        let build = &mut record.builds[idx];
        build.phase = next_fsm.phase.unwrap_or(PureTemplateBuildPhase::Building);
        build.build_epoch = next_fsm.build_epoch;
        build.assigned_builder_node = Some(node_id.to_owned());
        build.lease_expires_unix_ms = Some(now_unix_ms.saturating_add(lease_ms.max(1)));
        build.updated_unix_ms = now_unix_ms;
        let dispatched = ClaimedTemplateBuild {
            tenant: record.tenant.clone(),
            template_id: record.template_id.clone(),
            version: build.version,
            build_id: Some(build.build_id.clone()),
            build_epoch: build.build_epoch,
            spec: build.spec.clone(),
            base_template_id: build.effective_base_template_id().map(str::to_owned),
        };
        if record.effective_active_version().is_none() {
            record.status = TemplateStatus::Building;
            record.assigned_builder_node = Some(node_id.to_owned());
            record.updated_unix_ms = now_unix_ms;
        }
        return Some(dispatched);
    }

    // Legacy template record (no embedded `builds` vector).
    if record.status == TemplateStatus::Pending && record.pool() == target_pool {
        record.status = TemplateStatus::Building;
        record.assigned_builder_node = Some(node_id.to_owned());
        record.updated_unix_ms = now_unix_ms;
        return Some(ClaimedTemplateBuild {
            tenant: record.tenant.clone(),
            template_id: record.template_id.clone(),
            version: record.version,
            build_id: None,
            build_epoch: 0,
            spec: record.spec.clone(),
            base_template_id: record.effective_base_template_id().map(str::to_owned),
        });
    }
    None
}

/// Reaps expired `Waiting`/`Uploading` orphan allocations (-> `Cancelled`) and
/// expired-lease `Building` jobs (-> `Failed`) on `record`, without touching any
/// live `Ready` template version (`INV-L10`, ADR-024).
pub fn reap_expired_template_builds_on_record(
    record: &mut TemplateRecord,
    now_unix_ms: u64,
) -> Vec<TemplateBuildRecord> {
    let mut reaped = Vec::new();
    let has_live_active = record.effective_active_version().is_some();

    for idx in 0..record.builds.len() {
        let phase = record.builds[idx].phase;
        let expired_orphan = matches!(
            phase,
            PureTemplateBuildPhase::Waiting | PureTemplateBuildPhase::Uploading
        ) && record.builds[idx]
            .orphan_expires_unix_ms
            .is_some_and(|exp| now_unix_ms >= exp);
        let expired_lease = phase == PureTemplateBuildPhase::Building
            && record.builds[idx]
                .lease_expires_unix_ms
                .is_some_and(|exp| now_unix_ms >= exp);
        if !expired_orphan && !expired_lease {
            continue;
        }

        let mut fsm = project_build_fsm_state(record, &record.builds[idx], None);
        let expire_ev = if expired_orphan {
            FsmTemplateBuildEvent::ExpireOrphanTtl
        } else {
            FsmTemplateBuildEvent::ExpireWorkerLease
        };
        let Ok(step1) = TemplateBuildFsm::step(&fsm, &expire_ev) else {
            continue;
        };
        fsm = step1.state;
        let Ok(step2) = TemplateBuildFsm::step(&fsm, &FsmTemplateBuildEvent::ReapExpired) else {
            continue;
        };
        if TemplateBuildFsm::check_invariants(&step2.state).is_err() {
            continue;
        }

        let build = &mut record.builds[idx];
        build.phase = step2.state.phase.unwrap_or(if expired_orphan {
            PureTemplateBuildPhase::Cancelled
        } else {
            PureTemplateBuildPhase::Failed
        });
        build.assigned_builder_node = None;
        build.lease_expires_unix_ms = None;
        build.orphan_expires_unix_ms = None;
        build.error = Some(if expired_orphan {
            "build allocation expired before start (orphan TTL)".to_owned()
        } else {
            "builder worker lease expired before completion".to_owned()
        });
        build.updated_unix_ms = now_unix_ms;
        reaped.push(build.clone());
    }

    if !reaped.is_empty()
        && !has_live_active
        && !record.builds.iter().any(|b| !b.phase.is_terminal())
    {
        record.status = TemplateStatus::Failed;
        record.assigned_builder_node = None;
        record.error = reaped.last().and_then(|b| b.error.clone());
        record.updated_unix_ms = now_unix_ms;
    }
    if !reaped.is_empty() {
        record.prune_retained_builds();
    }
    reaped
}

/// Fails any active build on `record` assigned to a lost/restarted worker
/// `node_id` without ever clobbering an existing live `Ready` template version
/// (`INV-S23`, `INV-L10`).
pub fn fail_active_builds_for_node_on_record(
    record: &mut TemplateRecord,
    node_id: &str,
    reason: &str,
    at_unix_ms: u64,
) -> bool {
    let mut changed = false;
    let has_live_active = record.effective_active_version().is_some();

    if !record.builds.is_empty() {
        for idx in 0..record.builds.len() {
            let b_phase = record.builds[idx].phase;
            let assigned = record.builds[idx].assigned_builder_node.as_deref();
            if !b_phase.has_active_worker() || assigned != Some(node_id) {
                continue;
            }
            let fsm = project_build_fsm_state(record, &record.builds[idx], None);
            let epoch = record.builds[idx].build_epoch;
            let next_fsm = if b_phase == PureTemplateBuildPhase::Building {
                TemplateBuildFsm::step(&fsm, &FsmTemplateBuildEvent::ExpireWorkerLease)
                    .and_then(|o| {
                        TemplateBuildFsm::step(&o.state, &FsmTemplateBuildEvent::ReapExpired)
                    })
                    .map(|o| o.state)
            } else {
                TemplateBuildFsm::step(&fsm, &FsmTemplateBuildEvent::Fail { epoch })
                    .map(|o| o.state)
            };
            let Ok(next_state) = next_fsm else {
                continue;
            };
            if TemplateBuildFsm::check_invariants(&next_state).is_err() {
                continue;
            }
            let build = &mut record.builds[idx];
            build.phase = next_state.phase.unwrap_or(PureTemplateBuildPhase::Failed);
            build.assigned_builder_node = None;
            build.lease_expires_unix_ms = None;
            build.orphan_expires_unix_ms = None;
            build.error = Some(reason.to_owned());
            build.updated_unix_ms = at_unix_ms;
            changed = true;
        }
        if changed && !has_live_active && !record.builds.iter().any(|b| !b.phase.is_terminal()) {
            record.status = TemplateStatus::Failed;
            record.assigned_builder_node = None;
            record.error = Some(reason.to_owned());
            record.updated_unix_ms = at_unix_ms;
        }
        return changed;
    }

    if record.status == TemplateStatus::Building
        && record.assigned_builder_node.as_deref() == Some(node_id)
    {
        record.status = TemplateStatus::Failed;
        record.error = Some(reason.to_owned());
        record.updated_unix_ms = at_unix_ms;
        return true;
    }
    false
}

fn apply_event_fields_to_build(build: &mut TemplateBuildRecord, event: &TemplateBuildEvent) {
    if let Some(digest) = &event.resolved_oci_digest {
        build.resolved_oci_digest = Some(digest.clone());
    }
    if let Some(rootfs) = &event.rootfs_digest {
        build.rootfs_digest = Some(rootfs.clone());
    }
    if let Some(erofs) = &event.erofs_digest {
        build.erofs_digest = Some(erofs.clone());
        build
            .artifacts_by_format
            .insert("erofs".to_owned(), erofs.clone());
    }
    if let Some(erofs_idx) = &event.erofs_chunk_index_digest {
        build.erofs_chunk_index_digest = Some(erofs_idx.clone());
        build
            .artifacts_by_format
            .insert("erofs_chunk_index".to_owned(), erofs_idx.clone());
    }
    for (fmt, value) in &event.artifacts_by_format {
        if !fmt.trim().is_empty() && !value.trim().is_empty() {
            build.artifacts_by_format.insert(fmt.clone(), value.clone());
        }
    }
    if let Some(golden) = &event.golden_snapshot {
        build.golden_snapshot = Some(golden.clone());
        if let Some(compat) = event.compat_class_id.as_deref().filter(|s| !s.is_empty()) {
            build
                .golden_snapshots_by_compat
                .insert(compat.to_owned(), golden.clone());
        }
        if let Some(vcpu) = event.golden_vcpu_count {
            build.golden_vcpu_count = Some(vcpu);
        }
        if let Some(mem) = event.golden_memory_mib {
            build.golden_memory_mib = Some(mem);
        }
        if let Some(tap) = event.golden_tap_enabled {
            build.golden_tap_enabled = Some(tap);
        }
        if let Some(gpu_compat) = &event.golden_gpu_compat {
            build.golden_gpu_compat = Some(gpu_compat.clone());
        }
    }
    if let Some(init_path) = &event.init_path {
        build.init_path = Some(init_path.clone());
    }
    if let Some(meta) = &event.oci_metadata {
        build.oci_metadata = meta.clone();
    }
    if let Some(cache_key) = &event.cache_key {
        build.cache_key = Some(cache_key.clone());
    }
    if !event.logs.is_empty() {
        const MAX_BUILD_LOGS: usize = 500;
        build.build_logs.extend(event.logs.iter().cloned());
        if build.build_logs.len() > MAX_BUILD_LOGS {
            let drain = build.build_logs.len() - MAX_BUILD_LOGS;
            build.build_logs.drain(..drain);
        }
    }
}

fn promote_ready_build_to_template(
    record: &mut TemplateRecord,
    build: &TemplateBuildRecord,
    at_unix_ms: u64,
) {
    let current_active = record.effective_active_version().unwrap_or(0);
    if build.version < current_active {
        return;
    }
    record.version = build.version;
    record.status = TemplateStatus::Ready;
    record.active_build_id = Some(build.build_id.clone());
    record.active_version = Some(build.version);
    record.base_template_id.clone_from(&build.base_template_id);
    record.spec = build.spec.clone();
    record
        .resolved_oci_digest
        .clone_from(&build.resolved_oci_digest);
    record.rootfs_digest.clone_from(&build.rootfs_digest);
    record.erofs_digest.clone_from(&build.erofs_digest);
    record
        .erofs_chunk_index_digest
        .clone_from(&build.erofs_chunk_index_digest);
    record
        .canonical_rootfs_digest
        .clone_from(&build.canonical_rootfs_digest);
    record
        .artifacts_by_format
        .clone_from(&build.artifacts_by_format);
    record.golden_snapshot.clone_from(&build.golden_snapshot);
    record
        .golden_snapshots_by_compat
        .clone_from(&build.golden_snapshots_by_compat);
    record.golden_vcpu_count = build.golden_vcpu_count;
    record.golden_memory_mib = build.golden_memory_mib;
    record.golden_tap_enabled = build.golden_tap_enabled;
    record
        .golden_gpu_compat
        .clone_from(&build.golden_gpu_compat);
    record.init_path.clone_from(&build.init_path);
    record.oci_metadata = build.oci_metadata.clone();
    record.cache_key.clone_from(&build.cache_key);
    record
        .assigned_builder_node
        .clone_from(&build.assigned_builder_node);
    record.build_logs.clone_from(&build.build_logs);
    record.error = None;
    record.updated_unix_ms = at_unix_ms;
}

#[allow(clippy::too_many_lines)]
fn apply_two_phase_build_event(
    record: &mut TemplateRecord,
    build_idx: usize,
    event: &TemplateBuildEvent,
) -> bool {
    if record.status == TemplateStatus::Deleting {
        return false;
    }
    let build = &record.builds[build_idx];
    if build.version != event.version {
        return false;
    }
    // Enforce worker identity ownership during active worker execution.
    if build.phase.has_active_worker()
        && let Some(owner) = build.assigned_builder_node.as_deref()
        && owner != event.node_id
    {
        return false;
    }
    // Resolve incoming fence epoch (strict when supplied; fallback to current
    // build_epoch only for legacy workers without `build_epoch` wire field).
    let epoch = event.build_epoch.unwrap_or(build.build_epoch);
    let target_phase = event.phase.unwrap_or(match event.status {
        TemplateStatus::Ready => PureTemplateBuildPhase::Ready,
        TemplateStatus::Failed => PureTemplateBuildPhase::Failed,
        TemplateStatus::Building => PureTemplateBuildPhase::Building,
        TemplateStatus::Pending | TemplateStatus::Deleting => return false,
    });

    // Heartbeat / log progress update while Building.
    if target_phase == PureTemplateBuildPhase::Building {
        if build.phase != PureTemplateBuildPhase::Building || epoch != build.build_epoch {
            return false;
        }
        if build
            .lease_expires_unix_ms
            .is_some_and(|exp| event.at_unix_ms >= exp)
        {
            return false;
        }
        let has_live_active = record.effective_active_version().is_some();
        let build_mut = &mut record.builds[build_idx];
        build_mut.lease_expires_unix_ms = Some(
            event
                .at_unix_ms
                .saturating_add(DEFAULT_BUILD_WORKER_LEASE_MS),
        );
        build_mut.updated_unix_ms = event.at_unix_ms;
        apply_event_fields_to_build(build_mut, event);
        if !has_live_active {
            record.build_logs.clone_from(&build_mut.build_logs);
            record.updated_unix_ms = event.at_unix_ms;
        }
        return true;
    }

    let fsm_state = project_build_fsm_state(record, build, Some(event.at_unix_ms));
    let next_fsm = match target_phase {
        PureTemplateBuildPhase::Publishing => {
            match TemplateBuildFsm::step(&fsm_state, &FsmTemplateBuildEvent::BeginPublish { epoch })
            {
                Ok(out) => out.state,
                Err(_) => return false,
            }
        }
        PureTemplateBuildPhase::Ready => {
            if build.phase == PureTemplateBuildPhase::Ready {
                // Idempotent same-epoch retry is a safe no-op; stale epoch rejected.
                return false;
            }
            let pub_state = if build.phase == PureTemplateBuildPhase::Building {
                match TemplateBuildFsm::step(
                    &fsm_state,
                    &FsmTemplateBuildEvent::BeginPublish { epoch },
                ) {
                    Ok(out) => out.state,
                    Err(_) => return false,
                }
            } else {
                fsm_state
            };
            match TemplateBuildFsm::step(&pub_state, &FsmTemplateBuildEvent::CommitReady { epoch })
            {
                Ok(out) => out.state,
                Err(_) => return false,
            }
        }
        PureTemplateBuildPhase::Failed => {
            if build.phase == PureTemplateBuildPhase::Failed {
                return false;
            }
            match TemplateBuildFsm::step(&fsm_state, &FsmTemplateBuildEvent::Fail { epoch }) {
                Ok(out) => out.state,
                Err(_) => return false,
            }
        }
        PureTemplateBuildPhase::Waiting
        | PureTemplateBuildPhase::Uploading
        | PureTemplateBuildPhase::Queued
        | PureTemplateBuildPhase::Building
        | PureTemplateBuildPhase::Cancelled => return false,
    };

    if TemplateBuildFsm::check_invariants(&next_fsm).is_err() {
        return false;
    }

    let has_live_active = record.effective_active_version().is_some();
    let new_phase = next_fsm.phase.unwrap_or(target_phase);
    let build_mut = &mut record.builds[build_idx];
    build_mut.phase = new_phase;
    build_mut.updated_unix_ms = event.at_unix_ms;
    apply_event_fields_to_build(build_mut, event);
    match new_phase {
        PureTemplateBuildPhase::Publishing => {
            build_mut.lease_expires_unix_ms = Some(
                event
                    .at_unix_ms
                    .saturating_add(DEFAULT_BUILD_WORKER_LEASE_MS),
            );
        }
        PureTemplateBuildPhase::Ready => {
            build_mut.lease_expires_unix_ms = None;
            build_mut.orphan_expires_unix_ms = None;
            build_mut.error = None;
            let ready_snapshot = build_mut.clone();
            promote_ready_build_to_template(record, &ready_snapshot, event.at_unix_ms);
            record.prune_retained_builds();
        }
        PureTemplateBuildPhase::Failed => {
            build_mut.lease_expires_unix_ms = None;
            build_mut.orphan_expires_unix_ms = None;
            build_mut.assigned_builder_node = None;
            if let Some(err) = &event.error {
                build_mut.error = Some(err.clone());
            }
            let failed_err = build_mut.error.clone();
            let failed_logs = build_mut.build_logs.clone();
            if !has_live_active && !record.builds.iter().any(|b| !b.phase.is_terminal()) {
                record.status = TemplateStatus::Failed;
                record.assigned_builder_node = None;
                record.error = failed_err;
                record.build_logs = failed_logs;
                record.updated_unix_ms = event.at_unix_ms;
            }
            record.prune_retained_builds();
        }
        _ => {}
    }
    true
}

/// Applies a [`TemplateBuildEvent`] onto an existing [`TemplateRecord`],
/// routing two-phase builds through [`TemplateBuildFsm`] (`INV-S23`) and
/// preserving backward-compatible guards for legacy records and `Ready -> Ready`
/// multi-compatibility snapshot registration.
#[allow(clippy::too_many_lines)]
pub fn apply_template_build_event(record: &mut TemplateRecord, event: &TemplateBuildEvent) -> bool {
    // 1. Explicit `build_id` always targets a two-phase build record.
    if let Some(bid) = event.build_id.as_deref() {
        let Some(idx) = record.builds.iter().position(|b| b.build_id == bid) else {
            return false;
        };
        return apply_two_phase_build_event(record, idx, event);
    }
    // 2. Implicit match: an active (or matching-version) two-phase build record.
    if !record.builds.is_empty() {
        if let Some(idx) = record
            .builds
            .iter()
            .position(|b| b.version == event.version && !b.phase.is_terminal())
        {
            return apply_two_phase_build_event(record, idx, event);
        }
        // Reject stale callbacks targeting a Cancelled/Failed build even without build_id.
        if record
            .builds
            .iter()
            .any(|b| b.version == event.version && b.phase != PureTemplateBuildPhase::Ready)
        {
            return false;
        }
    }
    // 3. Legacy single-record path & `Ready -> Ready` multi-compat rebake registration.
    if !mabox_core::fsm::rollout::validate_template_build_event(
        record.version,
        event.version,
        record.status.as_fsm_status(),
        event.status.as_fsm_status(),
        record.assigned_builder_node.as_deref(),
        &event.node_id,
    ) {
        return false;
    }
    record.status = event.status;
    if event.status == TemplateStatus::Ready {
        record.active_version = Some(record.version);
    }
    if !event.node_id.is_empty() {
        record.assigned_builder_node = Some(event.node_id.clone());
    }
    record.updated_unix_ms = event.at_unix_ms;
    if let Some(digest) = &event.resolved_oci_digest {
        record.resolved_oci_digest = Some(digest.clone());
    }
    if let Some(rootfs) = &event.rootfs_digest {
        record.rootfs_digest = Some(rootfs.clone());
    }
    if let Some(erofs) = &event.erofs_digest {
        record.erofs_digest = Some(erofs.clone());
        record
            .artifacts_by_format
            .insert("erofs".to_owned(), erofs.clone());
    }
    if let Some(erofs_idx) = &event.erofs_chunk_index_digest {
        record.erofs_chunk_index_digest = Some(erofs_idx.clone());
        record
            .artifacts_by_format
            .insert("erofs_chunk_index".to_owned(), erofs_idx.clone());
    }
    for (fmt, value) in &event.artifacts_by_format {
        if !fmt.trim().is_empty() && !value.trim().is_empty() {
            record
                .artifacts_by_format
                .insert(fmt.clone(), value.clone());
        }
    }
    if let Some(golden) = &event.golden_snapshot {
        record.golden_snapshot = Some(golden.clone());
        if let Some(compat) = event.compat_class_id.as_deref().filter(|s| !s.is_empty()) {
            record
                .golden_snapshots_by_compat
                .insert(compat.to_owned(), golden.clone());
        }
        if let Some(vcpu) = event.golden_vcpu_count {
            record.golden_vcpu_count = Some(vcpu);
        }
        if let Some(mem) = event.golden_memory_mib {
            record.golden_memory_mib = Some(mem);
        }
        if let Some(tap) = event.golden_tap_enabled {
            record.golden_tap_enabled = Some(tap);
        }
        if let Some(gpu_compat) = &event.golden_gpu_compat {
            record.golden_gpu_compat = Some(gpu_compat.clone());
        }
    }
    if let Some(init_path) = &event.init_path {
        record.init_path = Some(init_path.clone());
    }
    if let Some(meta) = &event.oci_metadata {
        record.oci_metadata = meta.clone();
    }
    if let Some(cache_key) = &event.cache_key {
        record.cache_key = Some(cache_key.clone());
    }
    if !event.logs.is_empty() {
        const MAX_BUILD_LOGS: usize = 500;
        record.build_logs.extend(event.logs.iter().cloned());
        if record.build_logs.len() > MAX_BUILD_LOGS {
            let drain = record.build_logs.len() - MAX_BUILD_LOGS;
            record.build_logs.drain(..drain);
        }
    }
    if event.status == TemplateStatus::Ready {
        record.error = None;
    } else if let Some(err) = &event.error {
        record.error = Some(err.clone());
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn golden_snapshot_for_launch_enforces_shape_tap_and_compat_class() {
        let mut by_compat = BTreeMap::new();
        let l0_ref = GoldenSnapshotRef {
            source_sandbox: "tmpl-dev-v1".to_owned(),
            checkpoint_id: "golden-l0".to_owned(),
            working_set: None,
        };
        let l1_ref = GoldenSnapshotRef {
            source_sandbox: "tmpl-dev-v1".to_owned(),
            checkpoint_id: "golden-l1".to_owned(),
            working_set: None,
        };
        by_compat.insert("fc-x86_64-l0".to_owned(), l0_ref.clone());
        by_compat.insert("fc-x86_64-l1".to_owned(), l1_ref.clone());

        let record = TemplateRecord {
            tenant: "t1".to_owned(),
            template_id: "dev".to_owned(),
            alias: None,
            version: 1,
            status: TemplateStatus::Ready,
            active_build_id: None,
            active_version: Some(1),
            next_build_version: 2,
            builds: Vec::new(),
            base_template_id: None,
            spec: TemplateSpec {
                base_image: "/dev-rootfs.ext4".to_owned(),
                base_template_id: None,
                isolation_class: None,
                steps: Vec::new(),
                vcpu_count: 2,
                memory_mib: 2048,
                disk_size_mib: None,
                arch: "amd64".to_owned(),
                pool: "default".to_owned(),
                build_network_allowed_hosts: Vec::new(),
                registry_auth_ref: None,
                bake_snapshot: true,
                profile: None,
                harness: None,
                auto_prewarm: false,
                prewarm_replicas: None,
                gpu_count: 0,
                dockerfile: None,
            },
            resolved_oci_digest: None,
            rootfs_digest: Some("a".repeat(64)),
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            canonical_rootfs_digest: None,
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot: Some(l0_ref.clone()),
            golden_snapshots_by_compat: by_compat,
            golden_vcpu_count: Some(2),
            golden_memory_mib: Some(2048),
            golden_tap_enabled: Some(true),
            golden_gpu_compat: None,
            init_path: Some("/sbin/mabox-init".to_owned()),
            oci_metadata: TemplateOciMetadata::default(),
            cache_key: None,
            assigned_builder_node: None,
            build_logs: Vec::new(),
            error: None,
            created_unix_ms: 1,
            updated_unix_ms: 1,
        };

        assert_eq!(
            record.golden_snapshot_for_launch(2, 2048, Some("fc-x86_64-l0"), true),
            Some(&l0_ref)
        );
        assert_eq!(
            record.golden_snapshot_for_launch(2, 2048, Some("fc-x86_64-l1"), true),
            Some(&l1_ref)
        );
        // Shape, TAP, or compat mismatch cleanly returns None -> cold boot fallback.
        assert_eq!(
            record.golden_snapshot_for_launch(4, 2048, Some("fc-x86_64-l0"), true),
            None
        );
        assert_eq!(
            record.golden_snapshot_for_launch(2, 4096, Some("fc-x86_64-l0"), true),
            None
        );
        assert_eq!(
            record.golden_snapshot_for_launch(2, 2048, Some("fc-x86_64-l0"), false),
            None
        );
        assert_eq!(
            record.golden_snapshot_for_launch(2, 2048, Some("fc-x86_64-unknown"), true),
            None
        );

        // ADR-014 multi-format rootfs projection fields omit when empty and round-trip cleanly.
        let legacy_json = serde_json::to_value(&record).expect("serialize legacy template");
        assert!(legacy_json.get("canonical_rootfs_digest").is_none());
        assert!(legacy_json.get("artifacts_by_format").is_none());

        let mut multi_format = record;
        multi_format.canonical_rootfs_digest = Some("b".repeat(64));
        multi_format
            .artifacts_by_format
            .insert("ext4".to_owned(), "a".repeat(64));
        multi_format
            .artifacts_by_format
            .insert("erofs".to_owned(), "c".repeat(64));
        let encoded = serde_json::to_string(&multi_format).expect("serialize multi-format");
        let decoded: TemplateRecord = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded.canonical_rootfs_digest, Some("b".repeat(64)));
        assert_eq!(
            decoded.artifacts_by_format.get("ext4").map(String::as_str),
            Some("a".repeat(64).as_str())
        );
        assert_eq!(
            decoded.artifacts_by_format.get("erofs").map(String::as_str),
            Some("c".repeat(64).as_str())
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn apply_template_build_event_enforces_version_terminal_and_builder_guards() {
        let mut record = TemplateRecord {
            tenant: "t1".to_owned(),
            template_id: "tmpl-guard".to_owned(),
            alias: None,
            version: 2,
            status: TemplateStatus::Building,
            active_build_id: None,
            active_version: None,
            next_build_version: 3,
            builds: Vec::new(),
            base_template_id: None,
            spec: TemplateSpec {
                base_image: "/rootfs.ext4".to_owned(),
                base_template_id: None,
                isolation_class: None,
                steps: Vec::new(),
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
            },
            resolved_oci_digest: None,
            rootfs_digest: None,
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            canonical_rootfs_digest: None,
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot: None,
            golden_snapshots_by_compat: BTreeMap::new(),
            golden_vcpu_count: None,
            golden_memory_mib: None,
            golden_tap_enabled: None,
            golden_gpu_compat: None,
            init_path: None,
            oci_metadata: TemplateOciMetadata::default(),
            cache_key: None,
            assigned_builder_node: Some("builder-1".to_owned()),
            build_logs: Vec::new(),
            error: None,
            created_unix_ms: 100,
            updated_unix_ms: 100,
        };

        let make_event = |version: u64, node: &str, status: TemplateStatus| TemplateBuildEvent {
            tenant: "t1".to_owned(),
            template_id: "tmpl-guard".to_owned(),
            version,
            build_id: None,
            build_epoch: None,
            phase: None,
            node_id: node.to_owned(),
            status,
            resolved_oci_digest: None,
            rootfs_digest: None,
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot: None,
            compat_class_id: None,
            golden_vcpu_count: None,
            golden_memory_mib: None,
            golden_tap_enabled: None,
            golden_gpu_compat: None,
            init_path: None,
            oci_metadata: None,
            cache_key: None,
            logs: Vec::new(),
            error: None,
            at_unix_ms: 200,
        };

        // Version mismatch (both stale and future) rejected.
        assert!(!apply_template_build_event(
            &mut record,
            &make_event(1, "builder-1", TemplateStatus::Ready)
        ));
        assert!(!apply_template_build_event(
            &mut record,
            &make_event(3, "builder-1", TemplateStatus::Ready)
        ));
        // Wrong builder node rejected during active Building.
        assert!(!apply_template_build_event(
            &mut record,
            &make_event(2, "builder-2", TemplateStatus::Ready)
        ));
        // Regressing Building -> Pending rejected.
        assert!(!apply_template_build_event(
            &mut record,
            &make_event(2, "builder-1", TemplateStatus::Pending)
        ));
        // Owner completing Ready succeeds.
        assert!(apply_template_build_event(
            &mut record,
            &make_event(2, "builder-1", TemplateStatus::Ready)
        ));
        assert_eq!(record.status, TemplateStatus::Ready);

        // Regressing Ready -> Building / Pending / Failed rejected.
        assert!(!apply_template_build_event(
            &mut record,
            &make_event(2, "builder-1", TemplateStatus::Building)
        ));
        assert!(!apply_template_build_event(
            &mut record,
            &make_event(2, "builder-1", TemplateStatus::Failed)
        ));
        // Ready -> Ready multi-compat rebake from canary node succeeds.
        assert!(apply_template_build_event(
            &mut record,
            &make_event(2, "canary-v2", TemplateStatus::Ready)
        ));

        // Deleting rejects all events.
        record.status = TemplateStatus::Deleting;
        assert!(!apply_template_build_event(
            &mut record,
            &make_event(2, "builder-1", TemplateStatus::Ready)
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn two_phase_build_lifecycle_preserves_live_ready_template_and_fences_workers() {
        let base_spec = |img: &str| TemplateSpec {
            base_image: img.to_owned(),
            base_template_id: None,
            isolation_class: None,
            steps: Vec::new(),
            vcpu_count: 1,
            memory_mib: 512,
            disk_size_mib: None,
            arch: "amd64".to_owned(),
            pool: "pool-a".to_owned(),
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

        // Phase 1: allocate v1 (Waiting) -> not claimable until start.
        let (mut record, b1) = allocate_template_build_on_record(
            None,
            &CreateTemplateBuildInput {
                tenant: "acme".to_owned(),
                template_id: "py-app".to_owned(),
                alias: None,
                spec: base_spec("python:3.12-slim"),
                engine: PureBuildEngine::NativeSteps,
                auto_start: false,
                orphan_ttl_ms: Some(1_000),
                build_id: Some("bld-v1".to_owned()),
            },
            &[],
            100,
        )
        .expect("allocate v1");
        assert_eq!(b1.phase, PureTemplateBuildPhase::Waiting);
        assert_eq!(b1.version, 1);
        assert!(
            claim_queued_template_build_on_record(&mut record, "n1", "pool-a", 150, 5_000)
                .is_none(),
            "Waiting build must not be claimed before start"
        );

        // Phase 2: start v1 -> Queued -> claim -> Publishing -> non-cancellable -> Ready.
        let b1_started =
            start_template_build_on_record(&mut record, "bld-v1", &[], 200).expect("start v1");
        assert_eq!(b1_started.phase, PureTemplateBuildPhase::Queued);
        let d1 = claim_queued_template_build_on_record(&mut record, "n1", "pool-a", 250, 5_000)
            .expect("claim v1");
        assert_eq!(d1.build_id.as_deref(), Some("bld-v1"));
        assert_eq!(d1.build_epoch, 1);

        let pub_ev = TemplateBuildEvent {
            tenant: "acme".to_owned(),
            template_id: "py-app".to_owned(),
            version: 1,
            build_id: Some("bld-v1".to_owned()),
            build_epoch: Some(1),
            phase: Some(PureTemplateBuildPhase::Publishing),
            node_id: "n1".to_owned(),
            status: TemplateStatus::Building,
            resolved_oci_digest: None,
            rootfs_digest: Some("1".repeat(64)),
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot: None,
            compat_class_id: None,
            golden_vcpu_count: None,
            golden_memory_mib: None,
            golden_tap_enabled: None,
            golden_gpu_compat: None,
            init_path: None,
            oci_metadata: None,
            cache_key: None,
            logs: Vec::new(),
            error: None,
            at_unix_ms: 300,
        };
        assert!(apply_template_build_event(&mut record, &pub_ev));
        // Cancel during Publishing MUST fail closed (INV-S23).
        assert!(cancel_template_build_on_record(&mut record, "bld-v1", None, 310).is_err());

        // Stale epoch CommitReady rejected fail-closed.
        let mut stale_ready = pub_ev.clone();
        stale_ready.phase = Some(PureTemplateBuildPhase::Ready);
        stale_ready.status = TemplateStatus::Ready;
        stale_ready.build_epoch = Some(99);
        assert!(!apply_template_build_event(&mut record, &stale_ready));

        // Valid epoch CommitReady atomically promotes v1.
        let mut ready_v1 = stale_ready;
        ready_v1.build_epoch = Some(1);
        ready_v1.at_unix_ms = 350;
        assert!(apply_template_build_event(&mut record, &ready_v1));
        assert_eq!(record.status, TemplateStatus::Ready);
        assert_eq!(record.version, 1);
        assert_eq!(record.active_version, Some(1));
        assert_eq!(record.active_build_id.as_deref(), Some("bld-v1"));
        assert_eq!(
            record.rootfs_digest.as_deref(),
            Some("1".repeat(64).as_str())
        );

        // Allocate & start v2 while v1 stays live Ready.
        let (mut record, b2) = allocate_template_build_on_record(
            Some(&record),
            &CreateTemplateBuildInput {
                tenant: "acme".to_owned(),
                template_id: "py-app".to_owned(),
                alias: None,
                spec: base_spec("python:3.13-slim"),
                engine: PureBuildEngine::NativeSteps,
                auto_start: true,
                orphan_ttl_ms: None,
                build_id: Some("bld-v2".to_owned()),
            },
            &[record.clone()],
            400,
        )
        .expect("allocate v2");
        assert_eq!(b2.version, 2);
        assert_eq!(b2.phase, PureTemplateBuildPhase::Queued);
        // Live template stays v1 Ready!
        assert_eq!(record.status, TemplateStatus::Ready);
        assert_eq!(record.version, 1);
        assert_eq!(record.active_build_id.as_deref(), Some("bld-v1"));
        assert_eq!(record.spec.base_image, "python:3.12-slim");

        // Claim v2, then fail it via worker lease expiry -> v1 STILL live Ready!
        let d2 = claim_queued_template_build_on_record(&mut record, "n2", "pool-a", 450, 500)
            .expect("claim v2");
        assert_eq!(d2.build_id.as_deref(), Some("bld-v2"));
        let reaped = reap_expired_template_builds_on_record(&mut record, 1_000);
        assert_eq!(reaped.len(), 1);
        assert_eq!(reaped[0].phase, PureTemplateBuildPhase::Failed);
        assert_eq!(record.status, TemplateStatus::Ready);
        assert_eq!(record.version, 1);
        assert_eq!(record.active_build_id.as_deref(), Some("bld-v1"));
        assert_eq!(
            record.rootfs_digest.as_deref(),
            Some("1".repeat(64).as_str())
        );

        // Allocate v3 (Waiting with short orphan TTL) -> reaped to Cancelled.
        let (mut record, b3) = allocate_template_build_on_record(
            Some(&record),
            &CreateTemplateBuildInput {
                tenant: "acme".to_owned(),
                template_id: "py-app".to_owned(),
                alias: None,
                spec: base_spec("python:3.13-slim"),
                engine: PureBuildEngine::NativeSteps,
                auto_start: false,
                orphan_ttl_ms: Some(100),
                build_id: Some("bld-v3".to_owned()),
            },
            &[record.clone()],
            1_100,
        )
        .expect("allocate v3");
        assert_eq!(b3.version, 3);
        let reaped_orphan = reap_expired_template_builds_on_record(&mut record, 1_250);
        assert_eq!(reaped_orphan.len(), 1);
        assert_eq!(reaped_orphan[0].phase, PureTemplateBuildPhase::Cancelled);
        assert_eq!(record.status, TemplateStatus::Ready);
        assert_eq!(record.version, 1);

        // Allocate & commit v4 -> atomically cuts over live pointer from v1 to v4!
        let (mut record, b4) = allocate_template_build_on_record(
            Some(&record),
            &CreateTemplateBuildInput {
                tenant: "acme".to_owned(),
                template_id: "py-app".to_owned(),
                alias: None,
                spec: base_spec("python:3.13-slim"),
                engine: PureBuildEngine::NativeSteps,
                auto_start: true,
                orphan_ttl_ms: None,
                build_id: Some("bld-v4".to_owned()),
            },
            &[record.clone()],
            1_300,
        )
        .expect("allocate v4");
        assert_eq!(b4.version, 4);
        let d4 = claim_queued_template_build_on_record(&mut record, "n1", "pool-a", 1_350, 5_000)
            .expect("claim v4");
        let ready_v4 = TemplateBuildEvent {
            tenant: "acme".to_owned(),
            template_id: "py-app".to_owned(),
            version: 4,
            build_id: d4.build_id,
            build_epoch: Some(d4.build_epoch),
            phase: None, // legacy single-step Building -> Ready also works!
            node_id: "n1".to_owned(),
            status: TemplateStatus::Ready,
            resolved_oci_digest: None,
            rootfs_digest: Some("4".repeat(64)),
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot: None,
            compat_class_id: None,
            golden_vcpu_count: None,
            golden_memory_mib: None,
            golden_tap_enabled: None,
            golden_gpu_compat: None,
            init_path: None,
            oci_metadata: None,
            cache_key: None,
            logs: Vec::new(),
            error: None,
            at_unix_ms: 1_400,
        };
        assert!(apply_template_build_event(&mut record, &ready_v4));
        assert_eq!(record.status, TemplateStatus::Ready);
        assert_eq!(record.version, 4);
        assert_eq!(record.active_version, Some(4));
        assert_eq!(record.active_build_id.as_deref(), Some("bld-v4"));
        assert_eq!(record.spec.base_image, "python:3.13-slim");
        assert_eq!(
            record.rootfs_digest.as_deref(),
            Some("4".repeat(64).as_str())
        );
    }

    #[test]
    fn record_materialized_format_backfills_erofs_for_cross_tier_launch() {
        let l3_spec = TemplateSpec {
            base_image: "ubuntu:24.04".to_owned(),
            base_template_id: None,
            isolation_class: Some(IsolationClass::MicroVm),
            steps: Vec::new(),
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
        let mut l3_template = TemplateRecord {
            tenant: "acme".to_owned(),
            template_id: "l3-base".to_owned(),
            alias: None,
            version: 1,
            status: TemplateStatus::Ready,
            active_build_id: Some("bld-1".to_owned()),
            active_version: Some(1),
            next_build_version: 2,
            base_template_id: None,
            spec: l3_spec,
            assigned_builder_node: None,
            resolved_oci_digest: None,
            rootfs_digest: Some("a".repeat(64)),
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            canonical_rootfs_digest: None,
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot: None,
            golden_snapshots_by_compat: BTreeMap::new(),
            golden_vcpu_count: None,
            golden_memory_mib: None,
            golden_tap_enabled: None,
            golden_gpu_compat: None,
            init_path: None,
            oci_metadata: TemplateOciMetadata::default(),
            cache_key: None,
            build_logs: Vec::new(),
            error: None,
            builds: Vec::new(),
            created_unix_ms: 100,
            updated_unix_ms: 100,
        };

        // Before lazy EROFS backfill: ready for L3 MicroVm only.
        assert!(l3_template.has_materialized_format_for_isolation(IsolationClass::MicroVm));
        assert!(!l3_template.has_materialized_format_for_isolation(IsolationClass::UserKernel));
        assert!(!l3_template.has_materialized_format_for_isolation(IsolationClass::Container));

        // Empty format or empty digest must be ignored cleanly (no-op).
        l3_template.record_materialized_format("", &"c".repeat(64));
        l3_template.record_materialized_format("erofs", "");
        assert!(l3_template.artifacts_by_format.is_empty());
        assert!(l3_template.erofs_digest.is_none());

        // Non-erofs format records into artifacts_by_format without setting erofs_digest.
        let ext4_hex = "a".repeat(64);
        l3_template.record_materialized_format("ext4", &ext4_hex);
        assert_eq!(
            l3_template
                .artifacts_by_format
                .get("ext4")
                .map(String::as_str),
            Some(ext4_hex.as_str())
        );
        assert!(l3_template.erofs_digest.is_none());

        // After lazy EROFS backfill: `artifacts_by_format["erofs"]` + `erofs_digest` populated.
        let erofs_hex = "b".repeat(64);
        l3_template.record_materialized_format("erofs", &format!("cas://{erofs_hex}"));
        assert_eq!(
            l3_template.effective_erofs_digest(),
            Some(erofs_hex.as_str())
        );
        assert_eq!(
            l3_template
                .artifacts_by_format
                .get("erofs")
                .map(String::as_str),
            Some(erofs_hex.as_str())
        );
        assert!(l3_template.has_materialized_format_for_isolation(IsolationClass::UserKernel));
        assert!(l3_template.has_materialized_format_for_isolation(IsolationClass::Container));

        // MicroVm readiness via `artifacts_by_format["ext4"]` alone (no `rootfs_digest`),
        // and fail-closed when either digest is empty.
        let mut ext4_only = l3_template.clone();
        ext4_only.rootfs_digest = None;
        assert!(ext4_only.has_materialized_format_for_isolation(IsolationClass::MicroVm));
        ext4_only
            .artifacts_by_format
            .insert("ext4".to_owned(), String::new());
        assert!(!ext4_only.has_materialized_format_for_isolation(IsolationClass::MicroVm));
        ext4_only.artifacts_by_format.clear();
        ext4_only.rootfs_digest = Some(String::new());
        assert!(!ext4_only.has_materialized_format_for_isolation(IsolationClass::MicroVm));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn template_copy_blob_ref_validation_and_container_image_artifact_propagation() {
        let valid_blob = format!("blob://{}", "a".repeat(64));
        let mut valid_spec = TemplateSpec {
            base_image: "alpine:3.20".to_owned(),
            base_template_id: None,
            isolation_class: None,
            steps: vec![TemplateBuildStep::Copy {
                dest: "/opt/app.bin".to_owned(),
                content_base64: String::new(),
                content_blob_ref: Some(valid_blob),
                mode: Some(0o755),
            }],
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
        valid_spec.validate().expect("valid blob:// copy ref");

        // Reject malformed blob:// refs (wrong length, non-hex, wrong prefix).
        for bad in [
            "blob://short",
            &format!("blob://{}", "z".repeat(64)),
            "http://evil",
        ] {
            valid_spec.steps[0] = TemplateBuildStep::Copy {
                dest: "/opt/app.bin".to_owned(),
                content_base64: String::new(),
                content_blob_ref: Some(bad.to_owned()),
                mode: None,
            };
            assert!(
                valid_spec.validate().is_err(),
                "must reject invalid blob ref {bad}"
            );
        }
        // Reject Copy step providing both inline base64 and blob_ref, while
        // allowing an empty 0-byte inline file copy.
        valid_spec.steps[0] = TemplateBuildStep::Copy {
            dest: "/opt/app.bin".to_owned(),
            content_base64: "AA==".to_owned(),
            content_blob_ref: Some(format!("blob://{}", "a".repeat(64))),
            mode: None,
        };
        assert!(valid_spec.validate().is_err());
        valid_spec.steps[0] = TemplateBuildStep::Copy {
            dest: "/opt/empty.bin".to_owned(),
            content_base64: String::new(),
            content_blob_ref: None,
            mode: None,
        };
        valid_spec
            .validate()
            .expect("empty 0-byte inline copy is valid");

        // Verify `container_image_ref()`, `apply_template_build_event`, and
        // `apply_event_fields_to_build` propagate `artifacts_by_format["container_image"]`
        // while ignoring empty keys/values.
        let rec_spec = TemplateSpec {
            steps: Vec::new(),
            ..valid_spec
        };
        let mut rec = TemplateRecord {
            tenant: "t1".to_owned(),
            template_id: "node-nosnap".to_owned(),
            version: 1,
            alias: None,
            status: TemplateStatus::Building,
            active_build_id: None,
            active_version: None,
            next_build_version: 2,
            builds: Vec::new(),
            base_template_id: None,
            spec: rec_spec.clone(),
            resolved_oci_digest: None,
            rootfs_digest: None,
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            canonical_rootfs_digest: None,
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot: None,
            golden_snapshots_by_compat: BTreeMap::new(),
            golden_vcpu_count: None,
            golden_memory_mib: None,
            golden_tap_enabled: None,
            golden_gpu_compat: None,
            init_path: None,
            oci_metadata: TemplateOciMetadata::default(),
            cache_key: None,
            assigned_builder_node: Some("node-1".to_owned()),
            build_logs: Vec::new(),
            error: None,
            created_unix_ms: 100,
            updated_unix_ms: 100,
        };
        assert_eq!(rec.container_image_ref(), None);
        rec.artifacts_by_format
            .insert("container_image".to_owned(), "   ".to_owned());
        assert_eq!(rec.container_image_ref(), None);

        let mut artifacts = BTreeMap::new();
        artifacts.insert("container_image".to_owned(), "mabox-tmpl-abc:v1".to_owned());
        artifacts.insert(String::new(), "ignored".to_owned());
        artifacts.insert("empty_val".to_owned(), String::new());
        let event = TemplateBuildEvent {
            tenant: "t1".to_owned(),
            template_id: "node-nosnap".to_owned(),
            version: 1,
            build_id: None,
            build_epoch: None,
            phase: None,
            node_id: "node-1".to_owned(),
            status: TemplateStatus::Ready,
            resolved_oci_digest: Some("sha256:abc".to_owned()),
            rootfs_digest: None,
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            artifacts_by_format: artifacts,
            golden_snapshot: None,
            compat_class_id: None,
            golden_vcpu_count: None,
            golden_memory_mib: None,
            golden_tap_enabled: None,
            golden_gpu_compat: None,
            init_path: None,
            oci_metadata: None,
            cache_key: None,
            logs: Vec::new(),
            error: None,
            at_unix_ms: 200,
        };
        assert!(apply_template_build_event(&mut rec, &event));
        assert_eq!(rec.container_image_ref(), Some("mabox-tmpl-abc:v1"));
        assert!(!rec.artifacts_by_format.contains_key(""));
        assert!(!rec.artifacts_by_format.contains_key("empty_val"));
        let resolved_parent = ResolvedParentTemplate::from_record(&rec);
        assert_eq!(
            resolved_parent
                .artifacts_by_format
                .get("container_image")
                .map(String::as_str),
            Some("mabox-tmpl-abc:v1")
        );

        let mut build_rec = TemplateBuildRecord {
            build_id: "build-1".to_owned(),
            tenant: "t1".to_owned(),
            template_id: "node-nosnap".to_owned(),
            version: 1,
            engine: PureBuildEngine::default(),
            phase: PureTemplateBuildPhase::Queued,
            build_epoch: 1,
            base_template_id: None,
            spec: rec_spec,
            assigned_builder_node: Some("node-1".to_owned()),
            lease_expires_unix_ms: None,
            orphan_expires_unix_ms: None,
            resolved_oci_digest: None,
            rootfs_digest: None,
            erofs_digest: None,
            erofs_chunk_index_digest: None,
            canonical_rootfs_digest: None,
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot: None,
            golden_snapshots_by_compat: BTreeMap::new(),
            golden_vcpu_count: None,
            golden_memory_mib: None,
            golden_tap_enabled: None,
            golden_gpu_compat: None,
            init_path: None,
            oci_metadata: TemplateOciMetadata::default(),
            cache_key: None,
            build_logs: Vec::new(),
            error: None,
            created_unix_ms: 100,
            updated_unix_ms: 100,
        };
        apply_event_fields_to_build(&mut build_rec, &event);
        assert_eq!(
            build_rec
                .artifacts_by_format
                .get("container_image")
                .map(String::as_str),
            Some("mabox-tmpl-abc:v1")
        );
        assert!(!build_rec.artifacts_by_format.contains_key(""));
        assert!(!build_rec.artifacts_by_format.contains_key("empty_val"));
    }
}
