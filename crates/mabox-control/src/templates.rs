//! Dynamic OCI-backed template registry & build contract for `mabox`.
//!
//! Templates decouple **build-time** image construction (OCI image ingestion,
//! package installation steps, build-only egress allowlists, Golden Snapshot
//! baking) from **runtime** sandbox policies (per-tenant secrets, egress rules,
//! mounts, and hard TTLs).

use std::collections::BTreeMap;

use mabox_core::IsolationClass;
use mabox_core::fsm::node::GpuCheckpointCompatSpec;
use mabox_core::fsm::rollout::{
    IncrementalTemplateParentError, check_template_lineage_acyclic,
    is_template_pinned_by_active_incremental_build, validate_incremental_template_parent,
};
use serde::{Deserialize, Serialize};

use crate::{
    ControlError, GoldenSnapshotRef, default_pool_id, is_default_pool_id, normalize_pool_id,
};

/// Canonical offline base-image selector instructing a local builder node
/// (such as `mabox dev`) to bake from its pre-installed local rootfs artifact
/// (`MABOX_ARTIFACT_ROOTFS` or `~/.mabox/artifacts/rootfs.ext4`) with zero
/// outbound OCI registry pulls.
pub const LOCAL_ROOTFS_BASE_IMAGE: &str = "local://rootfs";

/// Returns `true` when `base_image` selects the canonical offline local rootfs
/// artifact ([`LOCAL_ROOTFS_BASE_IMAGE`]).
#[must_use]
pub fn is_local_rootfs_base_image(base_image: &str) -> bool {
    base_image
        .trim()
        .eq_ignore_ascii_case(LOCAL_ROOTFS_BASE_IMAGE)
}

/// Returns `true` when `base_image` uses the `local://` URI scheme.
#[must_use]
pub fn has_local_base_image_scheme(base_image: &str) -> bool {
    base_image
        .trim()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("local://"))
}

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
    /// Write a file into the guest filesystem during build (`content_base64` decoded on worker).
    Copy {
        dest: String,
        content_base64: String,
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
}

impl TemplateSpec {
    /// Returns the effective target [`IsolationClass`] for this template spec
    /// (defaulting to [`IsolationClass::MicroVm`] when omitted).
    #[must_use]
    pub fn effective_isolation_class(&self) -> IsolationClass {
        self.isolation_class.unwrap_or(IsolationClass::MicroVm)
    }

    /// Validates all fields fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when any field is empty, unsafe,
    /// or contains disallowed values.
    #[allow(clippy::too_many_lines)]
    pub fn validate(&self) -> Result<(), ControlError> {
        if let Some(base_id) = &self.base_template_id {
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
        if has_local_base_image_scheme(&self.base_image)
            && !is_local_rootfs_base_image(&self.base_image)
        {
            return Err(ControlError::InvalidSpec(format!(
                "unsupported local template base_image {:?}: only {:?} is supported",
                self.base_image, LOCAL_ROOTFS_BASE_IMAGE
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
                TemplateBuildStep::Copy { dest, .. } => {
                    if !dest.starts_with('/') || dest.contains("..") || dest.contains('\0') {
                        return Err(ControlError::InvalidSpec(format!(
                            "template copy dest must be a clean absolute path: {dest:?}"
                        )));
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
/// an active (`Pending` or `Building`) incremental template build referencing it.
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
    if let Some(child) = tenant_templates.iter().find(|t| {
        t.tenant == tenant
            && is_template_pinned_by_active_incremental_build(
                target_template_id,
                t.effective_base_template_id(),
                t.status.as_fsm_status(),
            )
    }) {
        return Err(ControlError::InvalidNodeState(format!(
            "template {tenant}/{target_template_id} is pinned by active incremental build {} (status={})",
            child.template_id,
            child.status.as_str()
        )));
    }
    Ok(())
}

/// Applies a [`TemplateBuildEvent`] onto an existing [`TemplateRecord`],
/// rejecting mismatched versions, terminal regressions, deleting templates,
/// and non-owner builder reports fail-closed.
pub fn apply_template_build_event(record: &mut TemplateRecord, event: &TemplateBuildEvent) -> bool {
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
            node_id: node.to_owned(),
            status,
            resolved_oci_digest: None,
            rootfs_digest: None,
            erofs_digest: None,
            erofs_chunk_index_digest: None,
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
    fn template_spec_accepts_local_rootfs_and_rejects_unknown_local_scheme_fail_closed() {
        let make = |base_image: &str| -> TemplateSpec {
            serde_json::from_value(serde_json::json!({ "base_image": base_image }))
                .expect("deserialize TemplateSpec")
        };

        assert!(make(LOCAL_ROOTFS_BASE_IMAGE).validate().is_ok());
        assert!(is_local_rootfs_base_image("LOCAL://ROOTFS"));
        assert!(make("local://unknown").validate().is_err());
        assert!(make("local://").validate().is_err());
        assert!(make("").validate().is_err());
    }
}
