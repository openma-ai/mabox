//! Core orchestration engine for Isolated Agent Worktrees (`mabox-workspace`).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_core::fsm::workspace::{
    BaseDiskSeedStrategy, PureWorktreeState, WorktreeDirtyCheck, WorktreeMergeAction,
    WorktreeRemoveError, WorktreeRollbackTarget, WorktreeSyncAction, evaluate_merge_apply_outcome,
    evaluate_sync_commit_advance, evaluate_worktree_remove_guard, is_base_disk_orphan_name,
    is_orphan_base_builder_sandbox, resolve_worktree_rollback_target,
    select_base_disk_seed_strategy,
};
use serde::{Deserialize, Serialize};

use crate::WorkspaceError;
use crate::client::{
    CreateSandboxRequest, ExecOutput, ExecRequest, ForkSandboxRequest, SandboxInfo, TemplateInfo,
    WorkspaceControlClient, WorkspaceMountSpec, WorkspaceSecretBinding,
};
use crate::config::{
    DEFAULT_BASE_DISK_BYTES, DEFAULT_MAX_PATCH_BYTES, ResolvedWorkspacePreset, SecretSpec,
    StorageBackend, WORKSPACE_CONFIG_REL_PATH, WorkspaceConfig, WorkspacePreset,
    default_worktrees_dir, normalize_base_exclude_entry, render_workspace_toml, repo_id,
    resolve_workspace_preset,
};
use crate::daemon::{ensure_local_dev, is_local_endpoint};
use crate::git::{
    HostBranchPublishResult, StageStore, StagedEntry, clone_disk_image_cow,
    create_sparse_disk_image, discover_repo_root, export_commit_delta,
    export_host_working_tree_delta, export_incremental_bundle, fetch_remote_ref,
    find_host_mke2fs_bin, freeze_cow_directory, freeze_cow_directory_with_excludes,
    has_ext4_superblock, host_working_tree_is_dirty, normalize_frozen_git_for_guest,
    pack_dir_to_seed_tar, publish_patch_to_host_branch, publish_patch_to_host_working_tree,
    remove_dir_fast, resolve_commit, supports_file_reflink, try_freeze_cow_directory_raw,
    try_pack_base_ext4_host,
};
use crate::patch::{PatchSummary, validate_patch};
use crate::registry::{
    BASE_DISK_SYNC_FORMAT_VERSION, BaseDiskMeta, FileLockGuard, StepRecord, WorktreeMode,
    WorktreeRecord, WorktreeRegistry, WorktreeState, acquire_file_lock, atomic_rename_replace,
    validate_worktree_name,
};

static REQ_SEQ: AtomicU64 = AtomicU64::new(1);

/// Minimum interval between `state.json` `last_activity_unix_ms` flushes on the
/// hot `exec` path so back-to-back commands avoid redundant disk rewrites.
const ACTIVITY_TOUCH_INTERVAL_MS: u64 = 5_000;

/// Options for [`WorkspaceEngine::init`].
#[derive(Clone, Debug, Default)]
pub struct InitOptions {
    pub preset: Option<WorkspacePreset>,
    pub template: Option<String>,
    pub test_cmd: Option<String>,
    pub default_base: Option<String>,
    pub publish_branch_prefix: Option<String>,
    pub idle_evict_secs: Option<u64>,
    pub storage_backend: Option<StorageBackend>,
    pub vcpu: Option<u8>,
    pub memory_mib: Option<u32>,
    pub base_exclude: Vec<String>,
    pub base_warmup_cmd: Option<String>,
    pub no_warmup: bool,
    pub extra_hide: Vec<String>,
    pub allow_hosts: Vec<String>,
    pub dry_run: bool,
}

/// Options for [`WorkspaceEngine::refresh_base`].
#[derive(Clone, Debug, Default)]
pub struct RefreshBaseOptions {
    /// Git ref to sync into `base.ext4` (defaults to `HEAD`).
    pub target_ref: Option<String>,
    /// Run `git fetch` on the host before syncing commits into `base.ext4`.
    pub fetch: bool,
    /// Rebuild `base.ext4` from scratch instead of incremental bundle sync.
    pub force_rebuild: bool,
}

/// Result returned by [`WorkspaceEngine::refresh_base`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RefreshBaseResult {
    pub backend: StorageBackend,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_disk_path: Option<PathBuf>,
    pub checked_out_commit: String,
    pub synced_commits: usize,
    pub rebuilt: bool,
    pub incremental_updated: bool,
}

/// Result returned by [`WorkspaceEngine::init`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InitResult {
    pub repo_root: PathBuf,
    pub config_path: PathBuf,
    pub config: WorkspaceConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_preset: Option<ResolvedWorkspacePreset>,
    #[serde(default)]
    pub written: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendered_toml: Option<String>,
}

/// Options for [`WorkspaceEngine::fork`].
#[derive(Clone, Debug, Default)]
pub struct ForkOptions {
    pub name: String,
    pub base: Option<String>,
    pub fetch: bool,
    pub from_worktree: Option<String>,
    pub template: Option<String>,
    pub allow_hosts: Vec<String>,
    pub allow_private_ips: Option<bool>,
    pub extra_mounts: Vec<WorkspaceMountSpec>,
    pub secrets: BTreeMap<String, SecretSpec>,
    pub extra_hide: Vec<String>,
    pub include_default_hides: bool,
    /// Optional explicit vCPU override (defaults to `.mabox/workspace.toml` `[runtime].vcpu`, then `1`).
    pub vcpu_count: Option<u8>,
    /// Optional explicit memory override in MiB (defaults to `.mabox/workspace.toml` `[runtime].memory_mib`, then `512`).
    pub memory_mib: Option<u32>,
    /// Optional explicit minimum isolation class (`micro_vm`, `user_kernel`, `container`, `isolate`).
    pub isolation_class: Option<String>,
    pub eager: bool,
    pub initial_exec: Option<Vec<String>>,
}

impl ForkOptions {
    /// Creates default fork options for `name`.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            base: None,
            fetch: false,
            from_worktree: None,
            template: None,
            allow_hosts: Vec::new(),
            allow_private_ips: None,
            extra_mounts: Vec::new(),
            secrets: BTreeMap::new(),
            extra_hide: Vec::new(),
            include_default_hides: true,
            vcpu_count: None,
            memory_mib: None,
            isolation_class: None,
            eager: false,
            initial_exec: None,
        }
    }
}

/// Result of [`WorkspaceEngine::fork`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ForkResult {
    pub worktree: WorktreeRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_exec_output: Option<ExecOutput>,
}

/// Live status entry returned by [`WorkspaceEngine::list`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WorktreeStatusView {
    pub repo_root: PathBuf,
    pub name: String,
    pub state: WorktreeState,
    pub mode: WorktreeMode,
    pub sandbox_id: Option<String>,
    pub parent_worktree: Option<String>,
    pub base_spec: String,
    pub base_commit: String,
    pub step_count: usize,
    pub last_checkpoint_id: Option<String>,
    #[serde(default)]
    pub last_activity_unix_ms: u64,
    pub created_at_unix_ms: u64,
}

/// Options for [`WorkspaceEngine::diff`].
#[derive(Clone, Debug, Default)]
pub struct DiffOptions {
    pub base: Option<String>,
    pub max_patch_bytes: Option<usize>,
}

/// Validated diff result returned by [`WorkspaceEngine::diff`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiffResult {
    pub worktree: String,
    pub base: String,
    pub patch: String,
    pub summary: PatchSummary,
}

/// Outcome status for [`WorkspaceEngine::merge`] and [`WorkspaceEngine::sync`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeStatus {
    Clean,
    Conflict,
    VerifyFailed,
}

/// Structured merge/sync outcome.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MergeResult {
    pub status: MergeStatus,
    pub target: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_commit: Option<String>,
    #[serde(default)]
    pub conflicts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_output: Option<String>,
}

/// Target mode for [`WorkspaceEngine::publish`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PublishMode {
    #[default]
    Branch,
    WorkingTree,
    Patch,
}

/// Options for [`WorkspaceEngine::publish`].
#[derive(Clone, Debug, Default)]
pub struct PublishOptions {
    pub mode: PublishMode,
    pub branch: Option<String>,
    pub message: Option<String>,
    pub verify: bool,
    pub force: bool,
    pub max_patch_bytes: Option<usize>,
}

/// Result returned by [`WorkspaceEngine::publish`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PublishResult {
    pub mode: PublishMode,
    pub worktree: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<HostBranchPublishResult>,
    pub summary: PatchSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<String>,
}

/// Configuration for constructing a [`WorkspaceEngine`].
#[derive(Clone, Debug)]
pub struct EngineSettings {
    pub repo_root: PathBuf,
    pub endpoint: String,
    pub tenant: String,
    pub worktrees_root: PathBuf,
    pub mabox_bin: Option<PathBuf>,
    pub auto_dev: bool,
}

impl EngineSettings {
    /// Builds settings for `start_dir` (resolving the enclosing Git repo root).
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::NotGitRepo`] if `start_dir` is outside a Git repo.
    pub fn discover(
        start_dir: &Path,
        endpoint: impl Into<String>,
        tenant: impl Into<String>,
    ) -> Result<Self, WorkspaceError> {
        let repo_root = discover_repo_root(start_dir)?;
        Ok(Self {
            repo_root,
            endpoint: endpoint.into(),
            tenant: tenant.into(),
            worktrees_root: default_worktrees_dir(),
            mabox_bin: None,
            auto_dev: true,
        })
    }
}

/// Upper-layer Isolated Agent Worktree orchestrator.
pub struct WorkspaceEngine<C: WorkspaceControlClient> {
    client: C,
    settings: EngineSettings,
}

impl<C: WorkspaceControlClient> WorkspaceEngine<C> {
    /// Constructs a new [`WorkspaceEngine`] wrapping `client`.
    #[must_use]
    pub fn new(client: C, settings: EngineSettings) -> Self {
        Self { client, settings }
    }

    /// Borrows the underlying control-plane client.
    #[must_use]
    pub fn client(&self) -> &C {
        &self.client
    }

    /// Borrows engine settings.
    #[must_use]
    pub fn settings(&self) -> &EngineSettings {
        &self.settings
    }

    fn load_config(&self) -> Result<WorkspaceConfig, WorkspaceError> {
        WorkspaceConfig::load_from_repo(&self.settings.repo_root)
    }

    fn load_registry(&self) -> Result<WorktreeRegistry, WorkspaceError> {
        WorktreeRegistry::load(
            &self.settings.worktrees_root,
            &self.settings.repo_root,
            &self.settings.endpoint,
            &self.settings.tenant,
        )
    }

    fn update_registry<T, F>(&self, f: F) -> Result<T, WorkspaceError>
    where
        F: FnOnce(&mut WorktreeRegistry) -> Result<T, WorkspaceError>,
    {
        WorktreeRegistry::update_locked(
            &self.settings.worktrees_root,
            &self.settings.repo_root,
            &self.settings.endpoint,
            &self.settings.tenant,
            f,
        )
    }

    fn unique_artifact_stem(name: &str) -> String {
        let seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed);
        let suffix = unix_now_ms() % 100_000;
        format!("{name}-{}-{suffix}-{seq}", std::process::id())
    }

    fn cleanup_local_artifacts(&self, record: &WorktreeRecord, remove_lowerdir: bool) {
        let project_dir = self.project_dir();
        if let Some(stage_dir) = &record.stage_dir
            && stage_dir.exists()
        {
            remove_dir_fast(&project_dir, stage_dir);
        }
        if let Some(patch_path) = &record.host_delta_patch
            && patch_path.exists()
        {
            let _ = fs::remove_file(patch_path);
        }
        if let Some(disk_path) = &record.disk_image
            && disk_path.exists()
        {
            let _ = fs::remove_file(disk_path);
        }
        if remove_lowerdir
            && let Some(lower) = &record.frozen_lowerdir
            && lower.exists()
        {
            remove_dir_fast(&project_dir, lower);
        }
    }

    async fn cleanup_failed_fork_artifacts(&self, record: &WorktreeRecord, owns_lowerdir: bool) {
        if let Some(sb_id) = &record.sandbox_id {
            let _ = self
                .client
                .destroy_sandbox(&self.settings.tenant, sb_id)
                .await;
        }
        self.cleanup_local_artifacts(record, owns_lowerdir);
    }

    fn project_dir(&self) -> PathBuf {
        WorktreeRegistry::project_dir(&self.settings.worktrees_root, &self.settings.repo_root)
    }

    async fn ensure_daemon_ready(&self) -> Result<(), WorkspaceError> {
        if !self.settings.auto_dev {
            return Ok(());
        }
        let _ = ensure_local_dev(
            &self.client,
            &self.settings.endpoint,
            self.settings.mabox_bin.as_deref(),
        )
        .await?;
        Ok(())
    }

    /// Initializes or updates `.mabox/workspace.toml` for the repository.
    ///
    /// # Errors
    ///
    /// Returns an error if reading or writing `.mabox/workspace.toml` fails.
    pub fn init(&self, opts: InitOptions) -> Result<InitResult, WorkspaceError> {
        let mut config = self.load_config()?;
        let resolved_preset = opts
            .preset
            .and_then(|preset| resolve_workspace_preset(preset, &self.settings.repo_root));

        if let Some(resolved) = &resolved_preset {
            // Do not force `config.template` unless the caller explicitly passed
            // `--template`, because `recommended_template` (e.g. `node-dev`) may
            // not have been built yet on a fresh host.
            config.runtime.vcpu = Some(resolved.vcpu);
            config.runtime.memory_mib = Some(resolved.memory_mib);
            for raw_exclude in &resolved.base_exclude {
                let norm = normalize_base_exclude_entry(raw_exclude)?;
                if !config.runtime.base_exclude.contains(&norm) {
                    config.runtime.base_exclude.push(norm);
                }
            }
            if let Some(warmup) = &resolved.base_warmup_cmd {
                config.runtime.base_warmup_cmd = Some(warmup.clone());
            }
            for host in &resolved.allow_hosts {
                if !config.network.allow_hosts.contains(host) {
                    config.network.allow_hosts.push(host.clone());
                }
            }
        }

        if let Some(template) = opts.template {
            config.template = (!template.trim().is_empty()).then_some(template);
        }
        if let Some(test_cmd) = opts.test_cmd {
            config.test_cmd = (!test_cmd.trim().is_empty()).then_some(test_cmd);
        }
        if let Some(default_base) = opts.default_base {
            config.default_base = default_base;
        }
        if let Some(prefix) = opts.publish_branch_prefix {
            config.publish_branch_prefix = prefix;
        }
        if let Some(idle) = opts.idle_evict_secs {
            config.runtime.idle_evict_secs = idle;
        }
        if let Some(backend) = opts.storage_backend {
            config.runtime.storage_backend = backend;
        }
        if let Some(vcpu) = opts.vcpu {
            if vcpu == 0 {
                return Err(WorkspaceError::Config(
                    "runtime.vcpu must be >= 1".to_owned(),
                ));
            }
            config.runtime.vcpu = Some(vcpu);
        }
        if let Some(memory_mib) = opts.memory_mib {
            if memory_mib < 128 {
                return Err(WorkspaceError::Config(format!(
                    "runtime.memory_mib must be >= 128, got {memory_mib}"
                )));
            }
            config.runtime.memory_mib = Some(memory_mib);
        }
        for raw_exclude in opts.base_exclude {
            let norm = normalize_base_exclude_entry(&raw_exclude)?;
            if !config.runtime.base_exclude.contains(&norm) {
                config.runtime.base_exclude.push(norm);
            }
        }
        if let Some(warmup) = opts.base_warmup_cmd {
            config.runtime.base_warmup_cmd = (!warmup.trim().is_empty()).then_some(warmup);
        }
        if opts.no_warmup {
            config.runtime.base_warmup_cmd = None;
        }
        if !opts.extra_hide.is_empty() {
            config.shadow.hide = config.effective_hide_paths(true, &opts.extra_hide);
        }
        for host in opts.allow_hosts {
            if !config.network.allow_hosts.contains(&host) {
                config.network.allow_hosts.push(host);
            }
        }

        if opts.dry_run {
            let config_path = self.settings.repo_root.join(WORKSPACE_CONFIG_REL_PATH);
            let rendered_toml = Some(render_workspace_toml(&config));
            return Ok(InitResult {
                repo_root: self.settings.repo_root.clone(),
                config_path,
                config,
                resolved_preset,
                written: false,
                rendered_toml,
            });
        }

        let config_path = config.save_to_repo(&self.settings.repo_root)?;
        Ok(InitResult {
            repo_root: self.settings.repo_root.clone(),
            config_path,
            config,
            resolved_preset,
            written: true,
            rendered_toml: None,
        })
    }

    /// Creates a new isolated worktree from the repository (`--base`) or from
    /// another existing worktree (`--from`).
    ///
    /// # Errors
    ///
    /// Returns an error if the name is invalid/duplicate, the base ref cannot
    /// be resolved, freezing fails, or the control plane rejects creation.
    #[allow(clippy::too_many_lines)]
    pub async fn fork(&self, opts: ForkOptions) -> Result<ForkResult, WorkspaceError> {
        validate_worktree_name(&opts.name)?;
        let config = self.load_config()?;
        let initial_registry = self.load_registry()?;

        if initial_registry.worktrees.contains_key(&opts.name) {
            return Err(WorkspaceError::AlreadyExists(format!(
                "worktree `{}` already exists",
                opts.name
            )));
        }

        let now = unix_now_ms();
        let attempt_stem = Self::unique_artifact_stem(&opts.name);
        let effective_hide =
            config.effective_hide_paths(opts.include_default_hides, &opts.extra_hide);
        let mut allow_hosts = config.network.allow_hosts.clone();
        for host in &opts.allow_hosts {
            if !allow_hosts.contains(host) {
                allow_hosts.push(host.clone());
            }
        }
        let mut merged_secrets = config.secrets.clone();
        for (k, v) in &opts.secrets {
            merged_secrets.insert(k.clone(), v.clone());
        }

        // Path A: Fork from another existing worktree (`--from <parent>`).
        if let Some(parent_name) = &opts.from_worktree {
            let parent = initial_registry
                .worktrees
                .get(parent_name)
                .cloned()
                .ok_or_else(|| WorkspaceError::NotFound(parent_name.clone()))?;

            let mut parent_checkpoint_update: Option<String> = None;
            let owns_lowerdir = parent.state == WorktreeState::Staged;

            let mut child = if parent.state == WorktreeState::Staged {
                // Both stay zero-RAM until first exec; O(1) clone backing storage + stage store.
                let child_stage = self.project_dir().join("stages").join(&attempt_stem);
                if let Some(parent_stage) = &parent.stage_dir
                    && parent_stage.exists()
                {
                    freeze_cow_directory(parent_stage, &child_stage, &[])?;
                }
                let (child_lower, child_disk, child_host_delta) =
                    if parent.mode == WorktreeMode::LocalBlock {
                        let child_disk = if let Some(parent_disk) = &parent.disk_image {
                            let dst = self
                                .project_dir()
                                .join("disks")
                                .join(format!("{attempt_stem}.ext4"));
                            clone_disk_image_cow(parent_disk, &dst)?;
                            Some(dst)
                        } else {
                            None
                        };
                        let child_delta = if let Some(parent_delta) = &parent.host_delta_patch
                            && parent_delta.is_file()
                        {
                            let dst = self.host_delta_patch_path(&attempt_stem);
                            if let Some(p) = dst.parent() {
                                fs::create_dir_all(p)?;
                            }
                            fs::copy(parent_delta, &dst)?;
                            Some(dst)
                        } else {
                            None
                        };
                        (None, child_disk, child_delta)
                    } else {
                        let child_lower = self.project_dir().join("bases").join(&attempt_stem);
                        if let Some(parent_lower) = &parent.frozen_lowerdir {
                            freeze_cow_directory(parent_lower, &child_lower, &effective_hide)?;
                        }
                        (Some(child_lower), None, None)
                    };
                WorktreeRecord {
                    name: opts.name.clone(),
                    sandbox_id: None,
                    state: WorktreeState::Staged,
                    parent_worktree: Some(parent.name.clone()),
                    base_spec: parent.base_spec.clone(),
                    base_commit: parent.base_commit.clone(),
                    guest_base_commit: parent.guest_base_commit.clone(),
                    mount_path: parent.mount_path.clone(),
                    mode: parent.mode,
                    template: opts.template.clone().or(parent.template.clone()),
                    vcpu_count: opts.vcpu_count.or(parent.vcpu_count),
                    memory_mib: opts.memory_mib.or(parent.memory_mib),
                    isolation_class: opts
                        .isolation_class
                        .clone()
                        .or(parent.isolation_class.clone()),
                    frozen_lowerdir: child_lower,
                    disk_image: child_disk,
                    host_delta_patch: child_host_delta,
                    pending_checkout_commit: parent.pending_checkout_commit.clone(),
                    stage_dir: Some(child_stage),
                    hide_paths: effective_hide,
                    extra_mounts: if opts.extra_mounts.is_empty() {
                        parent.extra_mounts.clone()
                    } else {
                        opts.extra_mounts.clone()
                    },
                    allow_hosts,
                    allow_private_ips: opts
                        .allow_private_ips
                        .unwrap_or(parent.allow_private_ips || config.network.allow_private_ips),
                    steps: parent.steps.clone(),
                    last_checkpoint_id: None,
                    last_activity_unix_ms: now,
                    created_at_unix_ms: now,
                }
            } else {
                // Live VM CoW fork: capture non-stopping checkpoint on parent, then fork.
                self.ensure_daemon_ready().await?;
                let parent_sb = parent.sandbox_id.as_deref().ok_or_else(|| {
                    WorkspaceError::InvalidState(format!(
                        "parent worktree `{parent_name}` has no backing sandbox"
                    ))
                })?;

                let cp_id = next_unique_id("wt-fork-cp");
                if parent.state == WorktreeState::Running {
                    let _ = self
                        .client
                        .pause_sandbox(&self.settings.tenant, parent_sb, &cp_id)
                        .await?;
                    let _ = self
                        .client
                        .resume_sandbox(&self.settings.tenant, parent_sb)
                        .await?;
                }
                let checkpoint_to_fork = if parent.state == WorktreeState::Running {
                    parent_checkpoint_update = Some(cp_id.clone());
                    cp_id
                } else {
                    parent.last_checkpoint_id.clone().ok_or_else(|| {
                        WorkspaceError::InvalidState(format!(
                            "paused parent worktree `{parent_name}` has no checkpoint id"
                        ))
                    })?
                };

                let child_sb_id = self.make_sandbox_id(&opts.name);
                let _ = self
                    .client
                    .fork_sandbox(ForkSandboxRequest {
                        tenant: self.settings.tenant.clone(),
                        source_sandbox: parent_sb.to_owned(),
                        child_sandbox: child_sb_id.clone(),
                        checkpoint_id: checkpoint_to_fork,
                        policy_override: None,
                    })
                    .await?;

                WorktreeRecord {
                    name: opts.name.clone(),
                    sandbox_id: Some(child_sb_id),
                    state: WorktreeState::Running,
                    parent_worktree: Some(parent.name.clone()),
                    base_spec: parent.base_spec.clone(),
                    base_commit: parent.base_commit.clone(),
                    guest_base_commit: parent.guest_base_commit.clone(),
                    mount_path: parent.mount_path.clone(),
                    mode: parent.mode,
                    template: opts.template.clone().or(parent.template.clone()),
                    vcpu_count: opts.vcpu_count.or(parent.vcpu_count),
                    memory_mib: opts.memory_mib.or(parent.memory_mib),
                    isolation_class: opts
                        .isolation_class
                        .clone()
                        .or(parent.isolation_class.clone()),
                    frozen_lowerdir: parent.frozen_lowerdir.clone(),
                    disk_image: None,
                    host_delta_patch: None,
                    pending_checkout_commit: None,
                    stage_dir: None,
                    hide_paths: effective_hide,
                    extra_mounts: if opts.extra_mounts.is_empty() {
                        parent.extra_mounts.clone()
                    } else {
                        opts.extra_mounts.clone()
                    },
                    allow_hosts,
                    allow_private_ips: opts
                        .allow_private_ips
                        .unwrap_or(parent.allow_private_ips || config.network.allow_private_ips),
                    steps: parent.steps.clone(),
                    last_checkpoint_id: None,
                    last_activity_unix_ms: now,
                    created_at_unix_ms: now,
                }
            };

            if let Err(err) = self.update_registry(|reg| {
                if reg.worktrees.contains_key(&opts.name) {
                    return Err(WorkspaceError::AlreadyExists(format!(
                        "worktree `{}` already exists",
                        opts.name
                    )));
                }
                if let Some(cp_id) = &parent_checkpoint_update
                    && let Some(parent_entry) = reg.worktrees.get_mut(parent_name)
                {
                    parent_entry.last_checkpoint_id = Some(cp_id.clone());
                }
                reg.worktrees.insert(opts.name.clone(), child.clone());
                Ok(())
            }) {
                self.cleanup_failed_fork_artifacts(&child, owns_lowerdir)
                    .await;
                return Err(err);
            }

            let mut initial_exec_output = None;
            if opts.eager || opts.initial_exec.is_some() {
                let effective_vcpu = opts
                    .vcpu_count
                    .or(child.vcpu_count)
                    .unwrap_or_else(|| config.effective_vcpu());
                let effective_mem = opts
                    .memory_mib
                    .or(child.memory_mib)
                    .unwrap_or_else(|| config.effective_memory_mib());
                child = self
                    .materialize_worktree_with_options(
                        &opts.name,
                        &merged_secrets,
                        effective_vcpu,
                        effective_mem,
                    )
                    .await?;
            }
            if let Some(cmd) = opts.initial_exec {
                let out = self
                    .exec(&opts.name, &cmd, None, BTreeMap::new(), None)
                    .await?;
                initial_exec_output = Some(out);
            }

            return Ok(ForkResult {
                worktree: child,
                initial_exec_output,
            });
        }

        // Path B: Fork from repository base (`working-tree`, `HEAD`, `origin/main`, `<sha>`).
        let base_spec = opts.base.unwrap_or_else(|| config.default_base.clone());
        if opts.fetch && base_spec != "working-tree" {
            fetch_remote_ref(&self.settings.repo_root, &base_spec)?;
        }

        let base_commit = if base_spec == "working-tree" {
            resolve_commit(&self.settings.repo_root, "HEAD")?
        } else {
            resolve_commit(&self.settings.repo_root, &base_spec)?
        };

        let is_local = is_local_endpoint(&self.settings.endpoint);
        let selected_template = opts.template.or(config.template.clone());
        let backend_pref = config.effective_storage_backend();
        let force_cloud_template = backend_pref == StorageBackend::CloudTemplate;

        if is_local && !force_cloud_template {
            let stage_dir = self.project_dir().join("stages").join(&attempt_stem);
            let reflink_ok = supports_file_reflink(&self.project_dir());
            if backend_pref == StorageBackend::BlockExt4 && !reflink_ok {
                return Err(WorkspaceError::Config(
                    "storage_backend = \"block-ext4\" requires a filesystem supporting O(1) file reflinks (macOS APFS, Linux XFS/Btrfs); set storage_backend = \"overlayfs\" on ext4/NTFS".to_owned(),
                ));
            }
            let use_block = match backend_pref {
                StorageBackend::BlockExt4 => true,
                StorageBackend::OverlayFs | StorageBackend::CloudTemplate => false,
                StorageBackend::Auto => reflink_ok,
            };

            let record = if use_block {
                let (base_disk_path, base_meta_path) = self.base_disk_paths();
                let target_ref_for_base = if base_spec == "working-tree" {
                    "HEAD"
                } else {
                    base_spec.as_str()
                };
                let advance_base_wt = base_spec == "working-tree" || base_spec == "HEAD";

                // If `base.ext4` already exists and covers `effective_hide`, clone it
                // immediately in O(1) (~0.2 ms) — incrementally syncing via `git bundle`
                // only when `base_commit` is newer than `base.ext4`. When `base.ext4`
                // has not been built yet, keep `fork` zero-VM and build `base.ext4`
                // lazily on first `exec` (or eagerly via `wt refresh-base` / `--eager`).
                let effective_exclude = config.effective_base_exclude();
                let ready_base = if base_disk_path.is_file()
                    && has_ext4_superblock(&base_disk_path)
                    && let Ok(Some(meta)) = BaseDiskMeta::load(&base_meta_path)
                    && hide_paths_covered(&meta.hide_paths, &effective_hide)
                    && meta.base_exclude == effective_exclude
                {
                    if meta.contains_commit(&base_commit)
                        && meta.warmup_cmd == config.runtime.base_warmup_cmd
                    {
                        Some((base_disk_path, meta))
                    } else {
                        self.try_prepare_base_disk(
                            &config,
                            backend_pref,
                            &effective_hide,
                            target_ref_for_base,
                            &base_commit,
                            advance_base_wt,
                            false,
                        )
                        .await?
                        .map(|(p, m, _, _)| (p, m))
                    }
                } else {
                    None
                };

                let (disk_image, pending_checkout_commit) =
                    if let Some((base_path, meta)) = ready_base {
                        let wt_disk = self
                            .project_dir()
                            .join("disks")
                            .join(format!("{attempt_stem}.ext4"));
                        clone_disk_image_cow(&base_path, &wt_disk)?;
                        let pending =
                            (meta.checked_out_commit != base_commit).then(|| base_commit.clone());
                        (Some(wt_disk), pending)
                    } else {
                        (None, None)
                    };

                let host_delta_patch = if base_spec == "working-tree"
                    && host_working_tree_is_dirty(&self.settings.repo_root)?
                {
                    let delta = export_host_working_tree_delta(
                        &self.settings.repo_root,
                        &base_commit,
                        &effective_hide,
                    )?;
                    if delta.is_empty() {
                        None
                    } else {
                        let patch_path = self.host_delta_patch_path(&attempt_stem);
                        if let Some(parent) = patch_path.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        fs::write(&patch_path, delta)?;
                        Some(patch_path)
                    }
                } else {
                    None
                };

                WorktreeRecord {
                    name: opts.name.clone(),
                    sandbox_id: None,
                    state: WorktreeState::Staged,
                    parent_worktree: None,
                    base_spec,
                    base_commit,
                    guest_base_commit: None,
                    mount_path: config.workdir.clone(),
                    mode: WorktreeMode::LocalBlock,
                    template: selected_template.clone(),
                    vcpu_count: opts.vcpu_count,
                    memory_mib: opts.memory_mib,
                    isolation_class: opts.isolation_class.clone(),
                    frozen_lowerdir: None,
                    disk_image,
                    host_delta_patch,
                    pending_checkout_commit,
                    stage_dir: Some(stage_dir),
                    hide_paths: effective_hide,
                    extra_mounts: opts.extra_mounts.clone(),
                    allow_hosts,
                    allow_private_ips: opts
                        .allow_private_ips
                        .unwrap_or(config.network.allow_private_ips),
                    steps: Vec::new(),
                    last_checkpoint_id: None,
                    last_activity_unix_ms: now,
                    created_at_unix_ms: now,
                }
            } else {
                let frozen_lowerdir = self.project_dir().join("bases").join(&attempt_stem);
                let effective_exclude = config.effective_base_exclude();
                freeze_cow_directory_with_excludes(
                    &self.settings.repo_root,
                    &frozen_lowerdir,
                    &effective_hide,
                    &effective_exclude,
                )?;
                let normalized_bare = normalize_frozen_git_for_guest(&frozen_lowerdir)?;

                // When branching from an explicit Git ref (e.g. `origin/main` or `HEAD`),
                // or when the host repo was bare (no checked-out files yet), reset ONLY
                // tracked files inside the private frozen CoW directory while preserving
                // warm ignored dependencies (`node_modules`, `target/`, etc.).
                if base_spec != "working-tree" || normalized_bare {
                    reset_frozen_dir_to_commit(&frozen_lowerdir, &base_commit)?;
                }

                WorktreeRecord {
                    name: opts.name.clone(),
                    sandbox_id: None,
                    state: WorktreeState::Staged,
                    parent_worktree: None,
                    base_spec,
                    base_commit,
                    guest_base_commit: None,
                    mount_path: config.workdir.clone(),
                    mode: WorktreeMode::LocalShadow,
                    template: selected_template.clone(),
                    vcpu_count: opts.vcpu_count,
                    memory_mib: opts.memory_mib,
                    isolation_class: opts.isolation_class.clone(),
                    frozen_lowerdir: Some(frozen_lowerdir),
                    disk_image: None,
                    host_delta_patch: None,
                    pending_checkout_commit: None,
                    stage_dir: Some(stage_dir),
                    hide_paths: effective_hide,
                    extra_mounts: opts.extra_mounts.clone(),
                    allow_hosts,
                    allow_private_ips: opts
                        .allow_private_ips
                        .unwrap_or(config.network.allow_private_ips),
                    steps: Vec::new(),
                    last_checkpoint_id: None,
                    last_activity_unix_ms: now,
                    created_at_unix_ms: now,
                }
            };

            if let Err(err) = self.update_registry(|reg| {
                if reg.worktrees.contains_key(&opts.name) {
                    return Err(WorkspaceError::AlreadyExists(format!(
                        "worktree `{}` already exists",
                        opts.name
                    )));
                }
                reg.worktrees.insert(opts.name.clone(), record.clone());
                Ok(())
            }) {
                self.cleanup_failed_fork_artifacts(&record, true).await;
                return Err(err);
            }

            // Eagerly materialize if caller asked for `--exec`, explicit eager boot,
            // or a template with a `start_cmd` background service.
            let mut must_materialize = opts.eager || opts.initial_exec.is_some();
            if !must_materialize
                && let Some(tmpl_id) = &selected_template
                && self.client.healthz().await.unwrap_or(false)
                && let Ok(Some(tmpl)) = self
                    .client
                    .get_template(&self.settings.tenant, tmpl_id)
                    .await
                && tmpl.has_start_cmd
            {
                must_materialize = true;
            }

            let final_record = if must_materialize {
                let effective_vcpu = opts.vcpu_count.unwrap_or_else(|| config.effective_vcpu());
                let effective_mem = opts
                    .memory_mib
                    .unwrap_or_else(|| config.effective_memory_mib());
                self.materialize_worktree_with_options(
                    &opts.name,
                    &merged_secrets,
                    effective_vcpu,
                    effective_mem,
                )
                .await?
            } else {
                record
            };

            let mut initial_exec_output = None;
            if let Some(cmd) = opts.initial_exec {
                let out = self
                    .exec(&opts.name, &cmd, None, BTreeMap::new(), None)
                    .await?;
                initial_exec_output = Some(out);
            }

            return Ok(ForkResult {
                worktree: final_record,
                initial_exec_output,
            });
        }

        // Cloud template mode (remote endpoint, or explicit local
        // `storage_backend = "cloud-template"`): boot directly from ADR-011
        // Template with zero host shadow copy and inject any host delta cleanly.
        if force_cloud_template && selected_template.is_none() {
            return Err(WorkspaceError::Config(
                "storage_backend = \"cloud-template\" requires a template (set `template = \"...\"` in .mabox/workspace.toml or pass --template)".to_owned(),
            ));
        }
        if is_local {
            self.ensure_daemon_ready().await?;
        }
        let effective_vcpu = opts.vcpu_count.unwrap_or_else(|| config.effective_vcpu());
        let effective_mem = opts
            .memory_mib
            .unwrap_or_else(|| config.effective_memory_mib());
        let sandbox_id = self.make_sandbox_id(&opts.name);
        let secret_bindings = to_secret_bindings(&merged_secrets);
        let _ = self
            .client
            .create_and_start_sandbox(CreateSandboxRequest {
                tenant: self.settings.tenant.clone(),
                sandbox_id: sandbox_id.clone(),
                template: selected_template.clone(),
                image_ref: "/rootfs.ext4".to_owned(),
                vcpu_count: effective_vcpu,
                memory_mib: effective_mem,
                mounts: opts.extra_mounts.clone(),
                allowed_hosts: allow_hosts.clone(),
                allow_private_ips: opts
                    .allow_private_ips
                    .unwrap_or(config.network.allow_private_ips),
                secrets: secret_bindings,
                idle_evict_secs: config.runtime.idle_evict_secs,
                isolation_class: opts.isolation_class.clone(),
            })
            .await?;

        // Inject local working-tree delta if branching from working-tree on cloud,
        // then anchor `refs/mabox/base`. Clean up the sandbox on any setup failure
        // so we never leak an orphaned running VM.
        let cloud_init_res: Result<String, WorkspaceError> = async {
            if base_spec == "working-tree" {
                let delta = export_host_working_tree_delta(
                    &self.settings.repo_root,
                    &base_commit,
                    &effective_hide,
                )?;
                if !delta.is_empty() {
                    self.client
                        .write_guest_file(
                            &self.settings.tenant,
                            &sandbox_id,
                            "/tmp/mabox-cloud-base.patch",
                            &delta,
                        )
                        .await?;
                    let apply_out = self
                        .client
                        .exec(ExecRequest {
                            tenant: self.settings.tenant.clone(),
                            sandbox_id: sandbox_id.clone(),
                            command: vec![
                                "/bin/sh".to_owned(),
                                "-lc".to_owned(),
                                "git -c safe.directory='*' -c core.hooksPath=/dev/null apply --whitespace=nowarn /tmp/mabox-cloud-base.patch && rm -f /tmp/mabox-cloud-base.patch".to_owned(),
                            ],
                            cwd: Some(config.workdir.clone()),
                            env: BTreeMap::new(),
                            timeout_ms: Some(30_000),
                        })
                        .await?;
                    if apply_out.exit_code != 0 {
                        return Err(WorkspaceError::Git(format!(
                            "failed to apply host working-tree delta into cloud sandbox: {}",
                            apply_out.stderr_lossy()
                        )));
                    }
                }
            }
            self.anchor_guest_base(&sandbox_id, &config.workdir, &base_commit)
                .await
        }
        .await;
        let guest_base_commit = match cloud_init_res {
            Ok(commit) => commit,
            Err(err) => {
                let _ = self
                    .client
                    .destroy_sandbox(&self.settings.tenant, &sandbox_id)
                    .await;
                return Err(err);
            }
        };

        let record = WorktreeRecord {
            name: opts.name.clone(),
            sandbox_id: Some(sandbox_id),
            state: WorktreeState::Running,
            parent_worktree: None,
            base_spec,
            base_commit,
            guest_base_commit: Some(guest_base_commit),
            mount_path: config.workdir.clone(),
            mode: WorktreeMode::CloudTemplate,
            template: selected_template,
            vcpu_count: opts.vcpu_count,
            memory_mib: opts.memory_mib,
            isolation_class: opts.isolation_class,
            frozen_lowerdir: None,
            disk_image: None,
            host_delta_patch: None,
            pending_checkout_commit: None,
            stage_dir: None,
            hide_paths: effective_hide,
            extra_mounts: opts.extra_mounts.clone(),
            allow_hosts,
            allow_private_ips: opts
                .allow_private_ips
                .unwrap_or(config.network.allow_private_ips),
            steps: Vec::new(),
            last_checkpoint_id: None,
            last_activity_unix_ms: now,
            created_at_unix_ms: now,
        };
        if let Err(err) = self.update_registry(|reg| {
            if reg.worktrees.contains_key(&opts.name) {
                return Err(WorkspaceError::AlreadyExists(format!(
                    "worktree `{}` already exists",
                    opts.name
                )));
            }
            reg.worktrees.insert(opts.name.clone(), record.clone());
            Ok(())
        }) {
            self.cleanup_failed_fork_artifacts(&record, true).await;
            return Err(err);
        }

        let mut initial_exec_output = None;
        if let Some(cmd) = opts.initial_exec {
            let out = self
                .exec(&opts.name, &cmd, None, BTreeMap::new(), None)
                .await?;
            initial_exec_output = Some(out);
        }

        Ok(ForkResult {
            worktree: record,
            initial_exec_output,
        })
    }

    /// Lists worktrees for the current repository (or all repositories when
    /// `all_projects == true`), reconciling live sandbox state from the server.
    ///
    /// # Errors
    ///
    /// Returns an error if the local registry cannot be read.
    pub async fn list(
        &self,
        all_projects: bool,
    ) -> Result<Vec<WorktreeStatusView>, WorkspaceError> {
        let live_map: HashMap<String, SandboxInfo> = if self.client.healthz().await.unwrap_or(false)
        {
            self.client
                .list_sandboxes(&self.settings.tenant)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|sb| (sb.sandbox.clone(), sb))
                .collect()
        } else {
            HashMap::new()
        };

        let registries = if all_projects {
            WorktreeRegistry::list_all(&self.settings.worktrees_root)?
        } else {
            vec![self.load_registry()?]
        };

        let mut views = Vec::new();
        for mut reg in registries {
            let mut state_updates: Vec<(String, WorktreeState, Option<String>)> = Vec::new();
            for record in reg.worktrees.values_mut() {
                let reconciled_state = match (&record.sandbox_id, record.state) {
                    (None, WorktreeState::Staged) => WorktreeState::Staged,
                    (Some(sb_id), current) => {
                        if let Some(live) = live_map.get(sb_id) {
                            match live.observed.as_str() {
                                "Running" => WorktreeState::Running,
                                "Paused" => WorktreeState::Paused,
                                "Stopped" | "Failed" => WorktreeState::Orphaned,
                                _ => current,
                            }
                        } else if !live_map.is_empty() {
                            WorktreeState::Orphaned
                        } else {
                            current
                        }
                    }
                    _ => WorktreeState::Orphaned,
                };
                if reconciled_state != record.state {
                    record.state = reconciled_state;
                    state_updates.push((
                        record.name.clone(),
                        reconciled_state,
                        record.sandbox_id.clone(),
                    ));
                }
                views.push(WorktreeStatusView {
                    repo_root: reg.repo_root.clone(),
                    name: record.name.clone(),
                    state: record.state,
                    mode: record.mode,
                    sandbox_id: record.sandbox_id.clone(),
                    parent_worktree: record.parent_worktree.clone(),
                    base_spec: record.base_spec.clone(),
                    base_commit: record.base_commit.clone(),
                    step_count: record.steps.len(),
                    last_checkpoint_id: record.last_checkpoint_id.clone(),
                    last_activity_unix_ms: if record.last_activity_unix_ms > 0 {
                        record.last_activity_unix_ms
                    } else {
                        record.created_at_unix_ms
                    },
                    created_at_unix_ms: record.created_at_unix_ms,
                });
            }
            if !state_updates.is_empty() {
                let _ = WorktreeRegistry::update_locked(
                    &self.settings.worktrees_root,
                    &reg.repo_root,
                    &reg.endpoint,
                    &reg.tenant,
                    |latest| {
                        for (wt_name, new_state, expected_sb) in &state_updates {
                            if let Some(entry) = latest.worktrees.get_mut(wt_name)
                                && entry.sandbox_id == *expected_sb
                            {
                                entry.state = *new_state;
                            }
                        }
                        Ok(())
                    },
                );
            }
        }
        Ok(views)
    }

    /// Returns the registry record for `name` (materializing if `ensure_running`
    /// is true).
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::NotFound`] if `name` is not registered.
    pub async fn get_worktree(
        &self,
        name: &str,
        ensure_running: bool,
    ) -> Result<WorktreeRecord, WorkspaceError> {
        let registry = self.load_registry()?;
        let record = registry
            .worktrees
            .get(name)
            .cloned()
            .ok_or_else(|| WorkspaceError::NotFound(name.to_owned()))?;
        if ensure_running {
            let config = self.load_config()?;
            let vcpu = record.vcpu_count.unwrap_or_else(|| config.effective_vcpu());
            let mem = record
                .memory_mib
                .unwrap_or_else(|| config.effective_memory_mib());
            return self
                .materialize_worktree_with_options(name, &config.secrets, vcpu, mem)
                .await;
        }
        Ok(record)
    }

    /// Executes a command inside worktree `name`, transparently materializing
    /// a `Staged` worktree or resuming a `Paused` one.
    ///
    /// # Errors
    ///
    /// Returns an error if the worktree does not exist, materialization fails,
    /// or execution fails.
    pub async fn exec(
        &self,
        name: &str,
        command: &[String],
        cwd: Option<String>,
        env: BTreeMap<String, String>,
        timeout_ms: Option<u64>,
    ) -> Result<ExecOutput, WorkspaceError> {
        if command.is_empty() {
            return Err(WorkspaceError::InvalidInput(
                "exec command cannot be empty".to_owned(),
            ));
        }

        // Optimistic fast path: when the local registry already records a
        // running sandbox, invoke `exec` directly without paying for preflight
        // `/healthz` + `get_sandbox` HTTP roundtrips. Only on transport or
        // lifecycle failure (stopped daemon, paused/evicted VM) do we fall back
        // to full materialization/resume and retry once.
        let cached = self.get_worktree(name, false).await?;
        if cached.state == WorktreeState::Running
            && let Some(sb_id) = cached.sandbox_id
        {
            let effective_cwd = Some(cwd.clone().unwrap_or(cached.mount_path));
            if let Ok(output) = self
                .client
                .exec(ExecRequest {
                    tenant: self.settings.tenant.clone(),
                    sandbox_id: sb_id,
                    command: command.to_vec(),
                    cwd: effective_cwd,
                    env: env.clone(),
                    timeout_ms,
                })
                .await
            {
                self.touch_activity(name)?;
                return Ok(output);
            }
        }

        let record = self.get_worktree(name, true).await?;
        let sandbox_id = record.sandbox_id.ok_or_else(|| {
            WorkspaceError::InvalidState(format!("worktree `{name}` has no running sandbox"))
        })?;
        let effective_cwd = Some(cwd.unwrap_or(record.mount_path));
        let output = self
            .client
            .exec(ExecRequest {
                tenant: self.settings.tenant.clone(),
                sandbox_id,
                command: command.to_vec(),
                cwd: effective_cwd,
                env,
                timeout_ms,
            })
            .await?;
        self.touch_activity(name)?;
        Ok(output)
    }

    /// Reads a file from a worktree. In `Staged` state, repo-relative paths
    /// are served in zero-RAM from `StageStore` + `frozen_lowerdir`; paths
    /// outside `/repo` transparently materialize the VM.
    ///
    /// # Errors
    ///
    /// Returns an error if the path is hidden/invalid or reading fails.
    pub async fn read_file(&self, name: &str, path: &str) -> Result<Vec<u8>, WorkspaceError> {
        let record = self.get_worktree(name, false).await?;
        if record.state == WorktreeState::Staged
            && let Some(rel) = to_repo_relative_if_inside(path, &record.mount_path)
            && let Some(stage_dir) = &record.stage_dir
        {
            let store = StageStore::new(stage_dir.clone());
            if let Some(lower) = &record.frozen_lowerdir {
                return store.read_file(lower, &rel, &record.hide_paths);
            }
            // In `LocalBlock` staged mode (no frozen directory copy), serve
            // directly from `StageStore` or the host repo (enforcing hide_paths)
            // with 0 MiB VM RAM.
            return store.read_file(&self.settings.repo_root, &rel, &record.hide_paths);
        }

        let running = self.get_worktree(name, true).await?;
        let sb_id = running.sandbox_id.ok_or_else(|| {
            WorkspaceError::InvalidState(format!("worktree `{name}` has no running sandbox"))
        })?;
        let guest_path = to_guest_path(path, &running.mount_path);
        self.client
            .read_guest_file(&self.settings.tenant, &sb_id, &guest_path)
            .await
    }

    /// Writes a file into a worktree. In `Staged` state, writes land in the
    /// case-sensitive `StageStore` with 0 MiB VM RAM until first `exec`.
    ///
    /// # Errors
    ///
    /// Returns an error if the path is hidden/invalid or writing fails.
    pub async fn write_file(
        &self,
        name: &str,
        path: &str,
        bytes: &[u8],
    ) -> Result<(), WorkspaceError> {
        let record = self.get_worktree(name, false).await?;
        if record.state == WorktreeState::Staged
            && let Some(rel) = to_repo_relative_if_inside(path, &record.mount_path)
            && let Some(stage_dir) = &record.stage_dir
        {
            let store = StageStore::new(stage_dir.clone());
            store.write_file(&rel, bytes, &record.hide_paths)?;
            self.touch_activity(name)?;
            return Ok(());
        }

        let running = self.get_worktree(name, true).await?;
        let sb_id = running.sandbox_id.ok_or_else(|| {
            WorkspaceError::InvalidState(format!("worktree `{name}` has no running sandbox"))
        })?;
        let guest_path = to_guest_path(path, &running.mount_path);
        self.client
            .write_guest_file(&self.settings.tenant, &sb_id, &guest_path, bytes)
            .await?;
        self.touch_activity(name)
    }

    /// Deletes a file inside a worktree.
    ///
    /// # Errors
    ///
    /// Returns an error if the path is hidden/invalid or deletion fails.
    pub async fn delete_file(&self, name: &str, path: &str) -> Result<(), WorkspaceError> {
        let record = self.get_worktree(name, false).await?;
        if record.state == WorktreeState::Staged
            && let Some(rel) = to_repo_relative_if_inside(path, &record.mount_path)
            && let Some(stage_dir) = &record.stage_dir
        {
            let lower = record
                .frozen_lowerdir
                .as_deref()
                .unwrap_or(self.settings.repo_root.as_path());
            let store = StageStore::new(stage_dir.clone());
            store.delete_file(Some(lower), &rel, &record.hide_paths)?;
            self.touch_activity(name)?;
            return Ok(());
        }

        let running = self.get_worktree(name, true).await?;
        let guest_path = to_guest_path(path, &running.mount_path);
        let out = self
            .exec(
                name,
                &[
                    "rm".to_owned(),
                    "-f".to_owned(),
                    "--".to_owned(),
                    guest_path,
                ],
                None,
                BTreeMap::new(),
                Some(15_000),
            )
            .await?;
        if out.exit_code != 0 {
            return Err(WorkspaceError::ExecFailed(format!(
                "rm failed: {}",
                out.stderr_lossy()
            )));
        }
        Ok(())
    }

    /// Records a lightweight in-VM Git step commit (`refs/mabox/wt/<name>`).
    /// When `vm_checkpoint == true`, also captures a full `mabox` VM checkpoint.
    ///
    /// # Errors
    ///
    /// Returns an error if creating the step commit or VM checkpoint fails.
    pub async fn step(
        &self,
        name: &str,
        message: &str,
        vm_checkpoint: bool,
    ) -> Result<StepRecord, WorkspaceError> {
        let mut env = BTreeMap::new();
        env.insert("MABOX_STEP_MSG".to_owned(), message.to_owned());
        env.insert("MABOX_WT_REF".to_owned(), format!("refs/mabox/wt/{name}"));
        let script = concat!(
            "set -e; ",
            "staged=0; ",
            "if [ -d /var/mabox/ovl/0/upper ] ",
            "  && [ -z \"$(find /var/mabox/ovl/0/upper -type c -print -quit 2>/dev/null)\" ] ",
            "  && [ -z \"$(find /var/mabox/ovl/0/upper -mindepth 4 -maxdepth 4 -type d -not -path '*/.git*' -print -quit 2>/dev/null)\" ] ",
            "  && [ -z \"$(git -c safe.directory='*' ls-files -u 2>/dev/null)\" ]; then ",
            "  u_list=$( (cd /var/mabox/ovl/0/upper && find . -mindepth 1 -maxdepth 4 -not -path './.git' -not -path './.git/*' ! -type d | sed 's|^\\./||' ; git -c safe.directory='*' diff-tree --no-commit-id --name-only -r refs/mabox/base HEAD 2>/dev/null || true) | sort -u ); ",
            "  cnt=$(printf '%s\\n' \"$u_list\" | sed '/^$/d' | wc -l); ",
            "  if [ \"$cnt\" -eq 0 ]; then staged=1; ",
            "  elif [ \"$cnt\" -le 128 ]; then ",
            "    printf '%s\\n' \"$u_list\" | sed '/^$/d' | tr '\\n' '\\0' | xargs -0 -r git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c core.fsync=none add -A -- && staged=1; ",
            "  fi; ",
            "fi; ",
            "if [ \"$staged\" -eq 0 ]; then ",
            "  git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c core.fsync=none add -A; ",
            "fi; ",
            "tree=$(git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c core.fsync=none write-tree); ",
            "parent=$(git -c safe.directory='*' rev-parse --verify HEAD 2>/dev/null || true); ",
            "if [ -n \"$parent\" ]; then ",
            "  sha=$(git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c core.fsync=none -c gc.auto=0 -c maintenance.auto=false -c user.name=mabox-worktree -c user.email=worktree@mabox.local commit-tree \"$tree\" -p \"$parent\" -m \"$MABOX_STEP_MSG\"); ",
            "else ",
            "  sha=$(git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c core.fsync=none -c gc.auto=0 -c maintenance.auto=false -c user.name=mabox-worktree -c user.email=worktree@mabox.local commit-tree \"$tree\" -m \"$MABOX_STEP_MSG\"); ",
            "fi; ",
            "printf 'update HEAD %s\\nupdate %s %s\\n' \"$sha\" \"$MABOX_WT_REF\" \"$sha\" | git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.fsync=none update-ref --stdin; ",
            "printf '%s' \"$sha\""
        );
        let out = self
            .exec(
                name,
                &["/bin/sh".to_owned(), "-lc".to_owned(), script.to_owned()],
                None,
                env,
                Some(30_000),
            )
            .await?;
        if out.exit_code != 0 {
            return Err(WorkspaceError::Git(format!(
                "in-VM step commit failed: {}",
                out.stderr_lossy()
            )));
        }
        let commit_sha = out.stdout_lossy().trim().to_owned();

        let vm_cp_id = if vm_checkpoint {
            let record = self.get_worktree(name, false).await?;
            let sandbox_id = record.sandbox_id.as_deref().ok_or_else(|| {
                WorkspaceError::InvalidState(format!("worktree `{name}` has no running sandbox"))
            })?;
            let cp_id = next_unique_id("wt-step-cp");
            let _ = self
                .client
                .pause_sandbox(&self.settings.tenant, sandbox_id, &cp_id)
                .await?;
            let _ = self
                .client
                .resume_sandbox(&self.settings.tenant, sandbox_id)
                .await?;
            Some(cp_id)
        } else {
            None
        };

        let step = self.update_registry(|registry| {
            let entry = registry
                .worktrees
                .get_mut(name)
                .ok_or_else(|| WorkspaceError::NotFound(name.to_owned()))?;
            let step_index = u64::try_from(entry.steps.len() + 1).unwrap_or(u64::MAX);
            let now = unix_now_ms();
            let step = StepRecord {
                step_index,
                commit_sha,
                message: message.to_owned(),
                created_at_unix_ms: now,
                vm_checkpoint_id: vm_cp_id.clone(),
            };
            entry.steps.push(step.clone());
            if let Some(cp_id) = vm_cp_id {
                entry.last_checkpoint_id = Some(cp_id);
            }
            entry.last_activity_unix_ms = now;
            Ok(step)
        })?;

        Ok(step)
    }

    /// Returns recorded step history for `name` (newest first, optionally
    /// capped by `limit`).
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::NotFound`] if `name` does not exist.
    pub fn log(&self, name: &str, limit: Option<usize>) -> Result<Vec<StepRecord>, WorkspaceError> {
        let registry = self.load_registry()?;
        let record = registry
            .worktrees
            .get(name)
            .ok_or_else(|| WorkspaceError::NotFound(name.to_owned()))?;
        let mut steps: Vec<StepRecord> = record.steps.iter().rev().cloned().collect();
        if let Some(max) = limit {
            steps.truncate(max);
        }
        Ok(steps)
    }

    /// Rolls back `name` to a previous code step (default: in-VM `git reset`)
    /// or to a full VM checkpoint (`vm_checkpoint_id`).
    ///
    /// # Errors
    ///
    /// Returns an error if the target step/checkpoint does not exist or reset fails.
    pub async fn rollback(
        &self,
        name: &str,
        step_ref: Option<&str>,
        vm_checkpoint_id: Option<&str>,
    ) -> Result<String, WorkspaceError> {
        let record = self.get_worktree(name, false).await?;
        let pure_state = to_pure_worktree_state(record.state);
        match resolve_worktree_rollback_target(
            pure_state,
            vm_checkpoint_id.is_some(),
            step_ref,
            &[],
            record.guest_base_commit.as_deref(),
        ) {
            WorktreeRollbackTarget::RestoreVmCheckpoint => {
                let cp_id = vm_checkpoint_id.unwrap_or_default();
                let sb_id = record.sandbox_id.as_deref().ok_or_else(|| {
                    WorkspaceError::InvalidState(format!(
                        "worktree `{name}` has no materialized sandbox for VM checkpoint rollback"
                    ))
                })?;
                self.ensure_daemon_ready().await?;
                let _ = self
                    .client
                    .restore_sandbox(&self.settings.tenant, sb_id, cp_id)
                    .await?;
                self.update_registry(|registry| {
                    if let Some(entry) = registry.worktrees.get_mut(name) {
                        entry.state = WorktreeState::Running;
                        entry.last_checkpoint_id = Some(cp_id.to_owned());
                        entry.last_activity_unix_ms = unix_now_ms();
                    }
                    Ok(())
                })?;
                return Ok(cp_id.to_owned());
            }
            WorktreeRollbackTarget::ClearStageKeepHostDelta => {
                if let Some(stage_dir) = &record.stage_dir {
                    StageStore::new(stage_dir.clone()).clear()?;
                }
                return Ok(record.base_commit);
            }
            WorktreeRollbackTarget::ResetToRef(_) => {}
        }

        let running = self.get_worktree(name, true).await?;
        let step_commits: Vec<&str> = running
            .steps
            .iter()
            .map(|s| s.commit_sha.as_str())
            .collect();
        let target_sha = match resolve_worktree_rollback_target(
            to_pure_worktree_state(running.state),
            false,
            step_ref,
            &step_commits,
            running.guest_base_commit.as_deref(),
        ) {
            WorktreeRollbackTarget::ResetToRef(target) => target.to_owned(),
            WorktreeRollbackTarget::RestoreVmCheckpoint
            | WorktreeRollbackTarget::ClearStageKeepHostDelta => "refs/mabox/base".to_owned(),
        };

        let mut env = BTreeMap::new();
        env.insert("MABOX_TARGET_REF".to_owned(), target_sha.clone());
        let out = self
            .exec(
                name,
                &[
                    "/bin/sh".to_owned(),
                    "-lc".to_owned(),
                    "set -e; git -c safe.directory='*' -c core.hooksPath=/dev/null reset --hard \"$MABOX_TARGET_REF\" >/dev/null && git -c safe.directory='*' -c core.hooksPath=/dev/null clean -fd >/dev/null && git -c safe.directory='*' rev-parse HEAD".to_owned(),
                ],
                None,
                env,
                Some(30_000),
            )
            .await?;
        if out.exit_code != 0 {
            return Err(WorkspaceError::Git(format!(
                "rollback to `{target_sha}` failed: {}",
                out.stderr_lossy()
            )));
        }
        let resolved = out.stdout_lossy().trim().to_owned();

        self.update_registry(|registry| {
            if let Some(entry) = registry.worktrees.get_mut(name) {
                if let Some(pos) = entry
                    .steps
                    .iter()
                    .rposition(|s| s.commit_sha == resolved || s.commit_sha == target_sha)
                {
                    entry.steps.truncate(pos + 1);
                } else if step_ref.is_none() && entry.steps.len() <= 1 {
                    entry.steps.clear();
                }
                entry.last_activity_unix_ms = unix_now_ms();
            }
            Ok(())
        })?;

        Ok(resolved)
    }

    /// Extracts and validates the clean source diff of `name`.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::UnsafePatch`] if the guest modified forbidden
    /// paths (`.git/**`, `hide_paths`, traversal, escaping symlinks, oversized).
    pub async fn diff(&self, name: &str, opts: DiffOptions) -> Result<DiffResult, WorkspaceError> {
        let record = self.get_worktree(name, false).await?;
        let max_bytes = opts.max_patch_bytes.unwrap_or(DEFAULT_MAX_PATCH_BYTES);

        if record.state == WorktreeState::Staged
            && opts.base.is_none()
            && let Some(stage_dir) = &record.stage_dir
        {
            let lower = record
                .frozen_lowerdir
                .as_deref()
                .unwrap_or(self.settings.repo_root.as_path());
            let store = StageStore::new(stage_dir.clone());
            let raw_patch = store.build_unified_diff(lower)?;
            let summary = validate_patch(&raw_patch, &record.hide_paths, max_bytes)?;
            return Ok(DiffResult {
                worktree: record.name,
                base: record.base_spec,
                patch: String::from_utf8_lossy(&raw_patch).into_owned(),
                summary,
            });
        }

        if record.state == WorktreeState::Running && record.sandbox_id.is_some() {
            let base_ref = match opts.base.as_deref() {
                Some(explicit) => explicit.to_owned(),
                None => record
                    .guest_base_commit
                    .clone()
                    .unwrap_or_else(|| "refs/mabox/base".to_owned()),
            };
            if let Ok(raw_patch) = self.extract_guest_patch(&record, &base_ref).await {
                let summary = validate_patch(&raw_patch, &record.hide_paths, max_bytes)?;
                return Ok(DiffResult {
                    worktree: record.name,
                    base: base_ref,
                    patch: String::from_utf8_lossy(&raw_patch).into_owned(),
                    summary,
                });
            }
        }

        let running = self.get_worktree(name, true).await?;
        let base_ref = match opts.base.as_deref() {
            Some(explicit) => explicit.to_owned(),
            None => running
                .guest_base_commit
                .clone()
                .unwrap_or_else(|| "refs/mabox/base".to_owned()),
        };

        let raw_patch = self.extract_guest_patch(&running, &base_ref).await?;
        let summary = validate_patch(&raw_patch, &running.hide_paths, max_bytes)?;

        Ok(DiffResult {
            worktree: running.name,
            base: base_ref,
            patch: String::from_utf8_lossy(&raw_patch).into_owned(),
            summary,
        })
    }

    /// Exports a validated source patch from `source` and merges it via Git
    /// 3-way merge inside `target`'s warm VM (preserving `target`'s build cache).
    ///
    /// # Errors
    ///
    /// Returns an error if either worktree does not exist or patch validation fails.
    #[allow(clippy::too_many_lines)]
    pub async fn merge(
        &self,
        target: &str,
        source: &str,
        verify: bool,
    ) -> Result<MergeResult, WorkspaceError> {
        if target == source {
            return Err(WorkspaceError::InvalidInput(
                "cannot merge a worktree into itself".to_owned(),
            ));
        }

        let source_diff = self.diff(source, DiffOptions::default()).await?;
        if source_diff.summary.is_empty() {
            return Ok(MergeResult {
                status: MergeStatus::Clean,
                target: target.to_owned(),
                source: source.to_owned(),
                step_commit: None,
                conflicts: Vec::new(),
                verify_exit_code: None,
                verify_output: None,
            });
        }

        let target_rec = self.get_worktree(target, true).await?;
        let target_sb = target_rec.sandbox_id.as_deref().ok_or_else(|| {
            WorkspaceError::InvalidState(format!("target worktree `{target}` has no sandbox"))
        })?;

        let (pre_head, pre_tree) = self.capture_merge_snapshot(target).await?;

        self.client
            .write_guest_file(
                &self.settings.tenant,
                target_sb,
                "/tmp/mabox-merge.patch",
                source_diff.patch.as_bytes(),
            )
            .await?;

        let merge_msg = format!("merge worktree `{source}`");
        let mut apply_env = BTreeMap::new();
        let apply_script = if verify {
            "trap 'rm -f /tmp/mabox-merge.patch' EXIT; git -c safe.directory='*' -c core.hooksPath=/dev/null apply --3way --whitespace=nowarn /tmp/mabox-merge.patch"
        } else {
            apply_env.insert("MABOX_MERGE_MSG".to_owned(), merge_msg.clone());
            apply_env.insert("MABOX_WT_REF".to_owned(), format!("refs/mabox/wt/{target}"));
            // Single-exec apply + step commit avoids a redundant full-tree
            // `git add -A` pass and extra HTTP roundtrip on large repos.
            concat!(
                "trap 'rm -f /tmp/mabox-merge.patch' EXIT; ",
                "git -c safe.directory='*' -c core.hooksPath=/dev/null apply --3way --whitespace=nowarn /tmp/mabox-merge.patch || exit $?; ",
                "git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c core.fsync=none add -A && ",
                "tree=$(git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c core.fsync=none write-tree) && ",
                "parent=$(git -c safe.directory='*' rev-parse --verify HEAD 2>/dev/null || true) && ",
                "sha=$(if [ -n \"$parent\" ]; then git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c core.fsync=none -c user.name=mabox-worktree -c user.email=worktree@mabox.local commit-tree \"$tree\" -p \"$parent\" -m \"$MABOX_MERGE_MSG\"; else git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c core.fsync=none -c user.name=mabox-worktree -c user.email=worktree@mabox.local commit-tree \"$tree\" -m \"$MABOX_MERGE_MSG\"; fi) && ",
                "printf 'update HEAD %s\\nupdate %s %s\\n' \"$sha\" \"$MABOX_WT_REF\" \"$sha\" | git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.fsync=none update-ref --stdin && ",
                "printf '%s' \"$sha\""
            )
        };

        let apply_out = self
            .exec(
                target,
                &[
                    "/bin/sh".to_owned(),
                    "-lc".to_owned(),
                    apply_script.to_owned(),
                ],
                None,
                apply_env,
                Some(60_000),
            )
            .await?;

        let verify_out = if apply_out.exit_code == 0 && verify {
            let config = self.load_config()?;
            if let Some(test_cmd) = config.test_cmd {
                Some(
                    self.exec(
                        target,
                        &["/bin/sh".to_owned(), "-lc".to_owned(), test_cmd],
                        None,
                        BTreeMap::new(),
                        Some(300_000),
                    )
                    .await?,
                )
            } else {
                None
            }
        } else {
            None
        };

        let step_commit = match evaluate_merge_apply_outcome(
            apply_out.exit_code,
            verify,
            verify_out.as_ref().map(|out| out.exit_code),
        ) {
            WorktreeMergeAction::RestoreSnapshotAndConflict => {
                let conflicts_out = self
                    .exec(
                        target,
                        &[
                            "/bin/sh".to_owned(),
                            "-lc".to_owned(),
                            "git -c safe.directory='*' -c core.hooksPath=/dev/null diff --name-only --diff-filter=U"
                                .to_owned(),
                        ],
                        None,
                        BTreeMap::new(),
                        Some(15_000),
                    )
                    .await?;
                let combined_apply_output =
                    format!("{}\n{}", apply_out.stdout_lossy(), apply_out.stderr_lossy());
                let mut conflicts =
                    extract_conflict_paths(&conflicts_out.stdout_lossy(), &combined_apply_output);
                if conflicts.is_empty() {
                    conflicts.push(combined_apply_output.trim().to_owned());
                }
                let _ = self
                    .restore_merge_snapshot(target, pre_head.as_deref(), pre_tree.as_deref())
                    .await;
                return Ok(MergeResult {
                    status: MergeStatus::Conflict,
                    target: target.to_owned(),
                    source: source.to_owned(),
                    step_commit: None,
                    conflicts,
                    verify_exit_code: None,
                    verify_output: None,
                });
            }
            WorktreeMergeAction::RestoreSnapshotAndVerifyFailed => {
                let test_out = verify_out.as_ref();
                let combined = test_out.map_or_else(String::new, |out| {
                    format!("{}{}", out.stdout_lossy(), out.stderr_lossy())
                });
                let _ = self
                    .restore_merge_snapshot(target, pre_head.as_deref(), pre_tree.as_deref())
                    .await;
                return Ok(MergeResult {
                    status: MergeStatus::VerifyFailed,
                    target: target.to_owned(),
                    source: source.to_owned(),
                    step_commit: None,
                    conflicts: Vec::new(),
                    verify_exit_code: test_out.map(|out| out.exit_code),
                    verify_output: Some(combined),
                });
            }
            WorktreeMergeAction::StepAndCommitClean => {
                self.step(target, &merge_msg, false).await?.commit_sha
            }
            WorktreeMergeAction::RecordInlineCommitClean => {
                let sha = apply_out.stdout_lossy().trim().to_owned();
                self.update_registry(|registry| {
                    if let Some(entry) = registry.worktrees.get_mut(target) {
                        let step_index = u64::try_from(entry.steps.len() + 1).unwrap_or(u64::MAX);
                        let now = unix_now_ms();
                        entry.steps.push(StepRecord {
                            step_index,
                            commit_sha: sha.clone(),
                            message: merge_msg,
                            created_at_unix_ms: now,
                            vm_checkpoint_id: None,
                        });
                        entry.last_activity_unix_ms = now;
                    }
                    Ok(())
                })?;
                sha
            }
        };

        Ok(MergeResult {
            status: MergeStatus::Clean,
            target: target.to_owned(),
            source: source.to_owned(),
            step_commit: Some(step_commit),
            conflicts: Vec::new(),
            verify_exit_code: verify.then_some(0),
            verify_output: None,
        })
    }

    /// Publishes validated source changes out of `name` into a host Git branch
    /// (non-destructive temp-index commit), the host working tree (atomic
    /// check-then-apply), or raw unified patch output.
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails, `--verify` fails, or applying fails.
    pub async fn publish(
        &self,
        name: &str,
        opts: PublishOptions,
    ) -> Result<PublishResult, WorkspaceError> {
        let config = self.load_config()?;
        let record = self.get_worktree(name, false).await?;
        let max_bytes = opts.max_patch_bytes.unwrap_or(DEFAULT_MAX_PATCH_BYTES);

        if opts.verify
            && let Some(test_cmd) = &config.test_cmd
        {
            let test_out = self
                .exec(
                    name,
                    &["/bin/sh".to_owned(), "-lc".to_owned(), test_cmd.clone()],
                    None,
                    BTreeMap::new(),
                    Some(300_000),
                )
                .await?;
            if test_out.exit_code != 0 {
                return Err(WorkspaceError::VerifyFailed(format!(
                    "test_cmd exited with {}: {}{}",
                    test_out.exit_code,
                    test_out.stdout_lossy(),
                    test_out.stderr_lossy()
                )));
            }
        }

        let diff_res = self
            .diff(
                name,
                DiffOptions {
                    base: None,
                    max_patch_bytes: Some(max_bytes),
                },
            )
            .await?;

        match opts.mode {
            PublishMode::Patch => Ok(PublishResult {
                mode: PublishMode::Patch,
                worktree: name.to_owned(),
                branch: None,
                summary: diff_res.summary,
                patch: Some(diff_res.patch),
            }),
            PublishMode::WorkingTree => {
                let summary = publish_patch_to_host_working_tree(
                    &self.settings.repo_root,
                    diff_res.patch.as_bytes(),
                    &record.hide_paths,
                    max_bytes,
                )?;
                Ok(PublishResult {
                    mode: PublishMode::WorkingTree,
                    worktree: name.to_owned(),
                    branch: None,
                    summary,
                    patch: None,
                })
            }
            PublishMode::Branch => {
                let branch_name = opts
                    .branch
                    .unwrap_or_else(|| format!("{}{name}", config.publish_branch_prefix));
                let message = opts
                    .message
                    .unwrap_or_else(|| format!("mabox worktree publish: {name}"));
                let branch_res = publish_patch_to_host_branch(
                    &self.settings.repo_root,
                    &record.base_commit,
                    diff_res.patch.as_bytes(),
                    &branch_name,
                    &message,
                    &record.hide_paths,
                    max_bytes,
                    opts.force,
                )?;
                Ok(PublishResult {
                    mode: PublishMode::Branch,
                    worktree: name.to_owned(),
                    summary: branch_res.summary.clone(),
                    branch: Some(branch_res),
                    patch: None,
                })
            }
        }
    }

    /// Pulls newer host changes from `from_ref` (e.g. `HEAD`, `origin/main`)
    /// into an existing warm worktree without losing its installed deps or
    /// build caches.
    ///
    /// # Errors
    ///
    /// Returns an error if resolving `from_ref`, diffing, or applying fails.
    #[allow(clippy::too_many_lines)]
    pub async fn sync(&self, name: &str, from_ref: &str) -> Result<MergeResult, WorkspaceError> {
        let record = self.get_worktree(name, true).await?;
        let target_commit = resolve_commit(&self.settings.repo_root, from_ref)?;
        if matches!(
            evaluate_sync_commit_advance(&record.base_commit, &target_commit, false, 0, false),
            WorktreeSyncAction::AlreadyUpToDate
        ) {
            return Ok(MergeResult {
                status: MergeStatus::Clean,
                target: name.to_owned(),
                source: from_ref.to_owned(),
                step_commit: None,
                conflicts: Vec::new(),
                verify_exit_code: None,
                verify_output: None,
            });
        }

        let delta = export_commit_delta(
            &self.settings.repo_root,
            &record.base_commit,
            &target_commit,
        )?;
        if matches!(
            evaluate_sync_commit_advance(
                &record.base_commit,
                &target_commit,
                delta.is_empty(),
                0,
                false,
            ),
            WorktreeSyncAction::AdvanceBaseOnly
        ) {
            self.update_registry(|registry| {
                if let Some(entry) = registry.worktrees.get_mut(name) {
                    entry.base_commit = target_commit;
                    entry.last_activity_unix_ms = unix_now_ms();
                }
                Ok(())
            })?;
            return Ok(MergeResult {
                status: MergeStatus::Clean,
                target: name.to_owned(),
                source: from_ref.to_owned(),
                step_commit: None,
                conflicts: Vec::new(),
                verify_exit_code: None,
                verify_output: None,
            });
        }
        let _ = validate_patch(&delta, &record.hide_paths, DEFAULT_MAX_PATCH_BYTES)?;

        let sb_id = record.sandbox_id.as_deref().ok_or_else(|| {
            WorkspaceError::InvalidState(format!("worktree `{name}` has no running sandbox"))
        })?;
        self.client
            .write_guest_file(
                &self.settings.tenant,
                sb_id,
                "/tmp/mabox-sync.patch",
                &delta,
            )
            .await?;

        let mut sync_env = BTreeMap::new();
        sync_env.insert(
            "MABOX_OLD_BASE".to_owned(),
            record
                .guest_base_commit
                .clone()
                .unwrap_or_else(|| "refs/mabox/base".to_owned()),
        );
        let sync_script = concat!(
            "set -e; ",
            "trap 'rm -f /tmp/mabox-sync.patch /tmp/mabox-sync-base.idx' EXIT; ",
            "git -c safe.directory='*' -c core.hooksPath=/dev/null add -A; ",
            "git -c safe.directory='*' -c core.hooksPath=/dev/null apply --3way --whitespace=nowarn /tmp/mabox-sync.patch; ",
            "old_base=$(git -c safe.directory='*' rev-parse --verify \"$MABOX_OLD_BASE\" 2>/dev/null || git -c safe.directory='*' rev-parse --verify refs/mabox/base 2>/dev/null || true); ",
            "if [ -n \"$old_base\" ]; then ",
            "  rm -f /tmp/mabox-sync-base.idx; ",
            "  if GIT_INDEX_FILE=/tmp/mabox-sync-base.idx git -c safe.directory='*' -c core.hooksPath=/dev/null read-tree \"$old_base\" ",
            "     && GIT_INDEX_FILE=/tmp/mabox-sync-base.idx git -c safe.directory='*' -c core.hooksPath=/dev/null apply --cached --whitespace=nowarn /tmp/mabox-sync.patch; then ",
            "    new_tree=$(GIT_INDEX_FILE=/tmp/mabox-sync-base.idx git -c safe.directory='*' -c core.hooksPath=/dev/null write-tree); ",
            "    new_base=$(git -c safe.directory='*' -c core.hooksPath=/dev/null -c user.name=mabox -c user.email=mabox@local commit-tree \"$new_tree\" -p \"$old_base\" -m 'mabox sync base'); ",
            "    git -c safe.directory='*' -c core.hooksPath=/dev/null update-ref refs/mabox/base \"$new_base\"; ",
            "    printf 'MABOX_NEW_BASE=%s\\n' \"$new_base\"; ",
            "  fi; ",
            "fi"
        );
        let out = self
            .exec(
                name,
                &[
                    "/bin/sh".to_owned(),
                    "-lc".to_owned(),
                    sync_script.to_owned(),
                ],
                None,
                sync_env,
                Some(60_000),
            )
            .await?;
        let new_guest_base = out
            .stdout_lossy()
            .lines()
            .find_map(|line| line.trim().strip_prefix("MABOX_NEW_BASE="))
            .map(str::trim)
            .filter(|sha| !sha.is_empty())
            .map(ToOwned::to_owned);

        let advance_guest_base = match evaluate_sync_commit_advance(
            &record.base_commit,
            &target_commit,
            false,
            out.exit_code,
            new_guest_base.is_some(),
        ) {
            WorktreeSyncAction::Conflict => {
                let conflicts_out = self
                    .exec(
                        name,
                        &[
                            "/bin/sh".to_owned(),
                            "-lc".to_owned(),
                            "git -c safe.directory='*' -c core.hooksPath=/dev/null diff --name-only --diff-filter=U"
                                .to_owned(),
                        ],
                        None,
                        BTreeMap::new(),
                        Some(15_000),
                    )
                    .await?;
                let combined_sync_output =
                    format!("{}\n{}", out.stdout_lossy(), out.stderr_lossy());
                let conflicts =
                    extract_conflict_paths(&conflicts_out.stdout_lossy(), &combined_sync_output);
                return Ok(MergeResult {
                    status: MergeStatus::Conflict,
                    target: name.to_owned(),
                    source: from_ref.to_owned(),
                    step_commit: None,
                    conflicts,
                    verify_exit_code: None,
                    verify_output: None,
                });
            }
            WorktreeSyncAction::CommitSync { advance_guest_base } => advance_guest_base,
            WorktreeSyncAction::AlreadyUpToDate | WorktreeSyncAction::AdvanceBaseOnly => false,
        };

        let step = self
            .step(name, &format!("sync from `{from_ref}`"), false)
            .await?;
        self.update_registry(|registry| {
            if let Some(entry) = registry.worktrees.get_mut(name) {
                entry.base_commit = target_commit;
                if advance_guest_base && let Some(ref new_base) = new_guest_base {
                    entry.guest_base_commit = Some(new_base.clone());
                }
                entry.last_activity_unix_ms = unix_now_ms();
            }
            Ok(())
        })?;

        Ok(MergeResult {
            status: MergeStatus::Clean,
            target: name.to_owned(),
            source: from_ref.to_owned(),
            step_commit: Some(step.commit_sha),
            conflicts: Vec::new(),
            verify_exit_code: None,
            verify_output: None,
        })
    }

    /// Destroys a worktree, cleans its local frozen base & staging artifacts,
    /// and prunes its registry entry.
    ///
    /// Refuses if unpublished source changes exist unless `force == true`.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::UnpublishedChanges`] if dirty and `!force`.
    pub async fn remove(&self, name: &str, force: bool) -> Result<(), WorkspaceError> {
        let registry = self.load_registry()?;
        let record = registry
            .worktrees
            .get(name)
            .cloned()
            .ok_or_else(|| WorkspaceError::NotFound(name.to_owned()))?;

        if !force && record.state != WorktreeState::Orphaned {
            let (dirty_check, verify_err_detail) = match record.state {
                WorktreeState::Staged => {
                    if let Some(dir) = &record.stage_dir {
                        match StageStore::new(dir.clone()).is_dirty() {
                            Ok(true) => (WorktreeDirtyCheck::Dirty, None),
                            Ok(false) => (WorktreeDirtyCheck::Clean, None),
                            Err(err) => (
                                WorktreeDirtyCheck::VerifyFailed,
                                Some(format!(
                                    "unable to verify whether staged worktree `{name}` is clean ({err}); pass --force to remove anyway"
                                )),
                            ),
                        }
                    } else {
                        (WorktreeDirtyCheck::Clean, None)
                    }
                }
                WorktreeState::Running | WorktreeState::Paused => {
                    match self.diff(name, DiffOptions::default()).await {
                        Ok(diff_res) if !diff_res.summary.is_empty() => {
                            (WorktreeDirtyCheck::Dirty, None)
                        }
                        Ok(_) => (WorktreeDirtyCheck::Clean, None),
                        Err(err) => (
                            WorktreeDirtyCheck::VerifyFailed,
                            Some(format!(
                                "unable to verify whether worktree `{name}` has unpublished changes ({err}); pass --force to remove anyway"
                            )),
                        ),
                    }
                }
                WorktreeState::Orphaned => (WorktreeDirtyCheck::Clean, None),
            };
            if let Err(reason) = evaluate_worktree_remove_guard(
                to_pure_worktree_state(record.state),
                force,
                dirty_check,
            ) {
                let message = match reason {
                    WorktreeRemoveError::UnpublishedChanges => format!(
                        "worktree `{name}` has unpublished source changes; publish first or pass --force"
                    ),
                    WorktreeRemoveError::UnableToVerifyClean => verify_err_detail.unwrap_or_else(|| {
                        format!(
                            "unable to verify whether worktree `{name}` is clean; pass --force to remove anyway"
                        )
                    }),
                };
                return Err(WorkspaceError::UnpublishedChanges(message));
            }
        }

        if let Some(sb_id) = &record.sandbox_id {
            let _ = self
                .client
                .destroy_sandbox(&self.settings.tenant, sb_id)
                .await;
        }

        // Atomically remove `name` from the freshly reloaded registry and check
        // whether any remaining sibling still references `frozen_lowerdir`.
        let (removed_record, remove_lowerdir) = self.update_registry(|reg| {
            let removed = reg
                .worktrees
                .remove(name)
                .ok_or_else(|| WorkspaceError::NotFound(name.to_owned()))?;
            let remove_lowerdir = removed.frozen_lowerdir.as_ref().is_some_and(|lower| {
                !reg.worktrees
                    .values()
                    .any(|other| other.frozen_lowerdir.as_ref() == Some(lower))
            });
            Ok((removed, remove_lowerdir))
        })?;

        // Clean up any sandbox that may have materialized between our initial
        // read and the atomic removal, then reap local disk artifacts outside `state.lock`.
        if removed_record.sandbox_id != record.sandbox_id
            && let Some(sb_id) = &removed_record.sandbox_id
        {
            let _ = self
                .client
                .destroy_sandbox(&self.settings.tenant, sb_id)
                .await;
        }

        self.cleanup_local_artifacts(&removed_record, remove_lowerdir);

        Ok(())
    }

    /// Re-bakes the project's warm OCI template Golden Snapshot (cloud or
    /// local template mode).
    ///
    /// # Errors
    ///
    /// Returns an error if no template is configured or rebuild fails.
    pub async fn refresh(
        &self,
        template_override: Option<&str>,
    ) -> Result<TemplateInfo, WorkspaceError> {
        let config = self.load_config()?;
        let template_id = template_override
            .map(ToOwned::to_owned)
            .or(config.template)
            .ok_or_else(|| {
                WorkspaceError::InvalidInput(
                    "no template configured; pass --template <ID> or set `template` in .mabox/workspace.toml".to_owned(),
                )
            })?;

        self.ensure_daemon_ready().await?;
        let existing = self
            .client
            .get_template(&self.settings.tenant, &template_id)
            .await?
            .ok_or_else(|| WorkspaceError::NotFound(format!("template `{template_id}`")))?;

        self.client
            .rebuild_template(&self.settings.tenant, &template_id, existing.spec)
            .await
    }

    /// Initializes or incrementally updates the repository's shared `base.ext4`
    /// block image so subsequent `wt fork` calls run in O(1) (~0.2 ms) via
    /// single-file `CoW` cloning (`APFS clonefile` / `XFS & Btrfs FICLONE`).
    ///
    /// When `opts.fetch` is true, runs `git fetch` on the host (reusing host
    /// credentials without exposing SSH keys or tokens to the VM) and transfers
    /// only the incremental `git bundle` delta into `base.ext4` atomically.
    ///
    /// # Errors
    ///
    /// Returns an error if Git resolution/fetching fails, the filesystem does
    /// not support reflinks when `storage_backend = "block-ext4"` is explicitly
    /// configured, or the builder VM fails.
    pub async fn refresh_base(
        &self,
        opts: RefreshBaseOptions,
    ) -> Result<RefreshBaseResult, WorkspaceError> {
        let config = self.load_config()?;
        let backend_pref = config.effective_storage_backend();
        let target_ref = opts.target_ref.unwrap_or_else(|| {
            if config.default_base == "working-tree" {
                "HEAD".to_owned()
            } else {
                config.default_base.clone()
            }
        });
        if opts.fetch && target_ref != "HEAD" && target_ref != "working-tree" {
            fetch_remote_ref(&self.settings.repo_root, &target_ref)?;
        }
        let resolve_target = if target_ref == "working-tree" {
            "HEAD"
        } else {
            target_ref.as_str()
        };
        let target_commit = resolve_commit(&self.settings.repo_root, resolve_target)?;
        let effective_hide = config.effective_hide_paths(true, &[]);

        if backend_pref == StorageBackend::CloudTemplate {
            return Ok(RefreshBaseResult {
                backend: StorageBackend::CloudTemplate,
                base_disk_path: None,
                checked_out_commit: target_commit,
                synced_commits: 0,
                rebuilt: false,
                incremental_updated: false,
            });
        }
        if !is_local_endpoint(&self.settings.endpoint) || backend_pref == StorageBackend::OverlayFs
        {
            return Ok(RefreshBaseResult {
                backend: StorageBackend::OverlayFs,
                base_disk_path: None,
                checked_out_commit: target_commit,
                synced_commits: 0,
                rebuilt: false,
                incremental_updated: false,
            });
        }

        let reflink_ok = supports_file_reflink(&self.project_dir());
        if !reflink_ok {
            if backend_pref == StorageBackend::BlockExt4 {
                return Err(WorkspaceError::Config(
                    "storage_backend = \"block-ext4\" requires a filesystem supporting O(1) file reflinks (macOS APFS, Linux XFS/Btrfs)".to_owned(),
                ));
            }
            return Ok(RefreshBaseResult {
                backend: StorageBackend::OverlayFs,
                base_disk_path: None,
                checked_out_commit: target_commit,
                synced_commits: 0,
                rebuilt: false,
                incremental_updated: false,
            });
        }

        let Some((disk_path, meta, rebuilt, incremental_updated)) = self
            .try_prepare_base_disk(
                &config,
                backend_pref,
                &effective_hide,
                resolve_target,
                &target_commit,
                true,
                opts.force_rebuild,
            )
            .await?
        else {
            return Ok(RefreshBaseResult {
                backend: StorageBackend::OverlayFs,
                base_disk_path: None,
                checked_out_commit: target_commit,
                synced_commits: 0,
                rebuilt: false,
                incremental_updated: false,
            });
        };

        Ok(RefreshBaseResult {
            backend: StorageBackend::BlockExt4,
            base_disk_path: Some(disk_path),
            checked_out_commit: meta.checked_out_commit,
            synced_commits: meta.synced_commits.len(),
            rebuilt,
            incremental_updated,
        })
    }

    fn base_disk_paths(&self) -> (PathBuf, PathBuf) {
        let dir = self.project_dir().join("base-disk");
        (dir.join("base.ext4"), dir.join("base-meta.json"))
    }

    // Boots a live Firecracker / Apple VZ builder microVM with `/dev/vdb` +
    // VirtioFS seed mounting and cannot be exercised in offline unit tests.
    // Its lock/orphan/publish state transitions are formally verified by
    // `BaseDiskLifecycleFsm` (`formal/ilvm/base_disk_lifecycle.ilvm`, 24/24
    // mutants killed) and measured on real Apple VZ hardware in
    // `benchmarks/results/ablations/2026-12-12_base-disk-seed-tar-and-flock.json`.
    #[cfg_attr(mutants, mutants::skip)]
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn try_prepare_base_disk(
        &self,
        config: &WorkspaceConfig,
        backend_pref: StorageBackend,
        hide_paths: &[String],
        target_ref: &str,
        target_commit: &str,
        advance_checked_out: bool,
        force_rebuild: bool,
    ) -> Result<Option<(PathBuf, BaseDiskMeta, bool, bool)>, WorkspaceError> {
        let (base_disk, base_meta_path) = self.base_disk_paths();
        let base_dir = self.project_dir().join("base-disk");
        fs::create_dir_all(&base_dir)?;
        let _lock = acquire_base_disk_lock(&base_dir.join("base.lock"))?;

        // Holding the exclusive OS lock on `base.lock` guarantees no other
        // process is building or syncing `base.ext4` for this repo. Sweep any
        // staging artifacts and builder sandboxes orphaned by a previous
        // SIGKILL / timeout so disk usage never accumulates across retries.
        self.sweep_base_disk_orphans(&base_dir).await;

        let effective_exclude = config.effective_base_exclude();
        let existing = if !force_rebuild
            && base_disk.is_file()
            && has_ext4_superblock(&base_disk)
            && let Ok(Some(meta)) = BaseDiskMeta::load(&base_meta_path)
            && meta.disk_size_bytes == DEFAULT_BASE_DISK_BYTES
            && hide_paths_covered(&meta.hide_paths, hide_paths)
            && meta.base_exclude == effective_exclude
        {
            Some(meta)
        } else {
            None
        };

        if let Some(mut meta) = existing {
            let warmup_stale = meta.warmup_cmd != config.runtime.base_warmup_cmd;
            if meta.contains_commit(target_commit)
                && !warmup_stale
                && (!advance_checked_out || meta.checked_out_commit == target_commit)
            {
                return Ok(Some((base_disk, meta, false, false)));
            }
            let updated = self
                .sync_commit_into_base_disk(
                    config,
                    &base_dir,
                    &base_disk,
                    &base_meta_path,
                    &mut meta,
                    target_ref,
                    target_commit,
                    advance_checked_out || warmup_stale,
                )
                .await?;
            return Ok(Some((base_disk, meta, false, updated)));
        }

        match self
            .build_base_disk_fresh(
                config,
                &base_dir,
                &base_disk,
                &base_meta_path,
                hide_paths,
                target_commit,
            )
            .await
        {
            Ok(Some(meta)) => Ok(Some((base_disk, meta, true, false))),
            Ok(None) => {
                if backend_pref == StorageBackend::BlockExt4 {
                    return Err(WorkspaceError::Config(
                        "guest image lacks `mkfs.ext4` (`e2fsprogs`) required for storage_backend = \"block-ext4\"; rebuild local artifacts with `mabox init --force` or set storage_backend = \"overlayfs\"".to_owned(),
                    ));
                }
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    async fn sweep_base_disk_orphans(&self, base_dir: &Path) {
        let orphans = collect_base_disk_orphan_paths(base_dir);
        if orphans.is_empty() {
            return;
        }
        // Best-effort destroy any runaway `base-init` / `base-sync` builder
        // sandboxes belonging to this repository before unlinking staging files
        // so a lingering VM cannot keep writing into an unlinked staging disk.
        let short_repo = &repo_id(&self.settings.repo_root)[..8];
        if let Ok(sandboxes) = self.client.list_sandboxes(&self.settings.tenant).await {
            for sb in sandboxes {
                if is_orphan_base_builder_sandbox(&sb.sandbox, short_repo) {
                    let _ = self
                        .client
                        .destroy_sandbox(&self.settings.tenant, &sb.sandbox)
                        .await;
                }
            }
        }
        let project_dir = self.project_dir();
        for path in orphans {
            if fs::remove_file(&path).is_err() {
                remove_dir_fast(&project_dir, &path);
            }
        }
    }

    // Boots a live builder microVM (`mkfs.ext4` + `tar -xf` + warmup inside
    // guest) and cannot be exercised in offline unit tests. Pure seed strategy
    // selection (`select_base_disk_seed_strategy`) and lifecycle ordering
    // (`BaseDiskLifecycleFsm`) are 100% mutation-tested in `mabox-core` and
    // verified by `formal/ilvm/base_disk_lifecycle.ilvm` + Apple VZ ablation.
    #[cfg_attr(mutants, mutants::skip)]
    #[allow(clippy::too_many_lines)]
    async fn build_base_disk_fresh(
        &self,
        config: &WorkspaceConfig,
        base_dir: &Path,
        base_disk: &Path,
        base_meta_path: &Path,
        hide_paths: &[String],
        base_commit: &str,
    ) -> Result<Option<BaseDiskMeta>, WorkspaceError> {
        self.ensure_daemon_ready().await?;
        let seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let clean_src = base_dir.join(format!("clean-src-{pid}-{seq}"));
        let seed_dir = base_dir.join(format!("seed-src-{pid}-{seq}"));
        let staging_disk = base_dir.join(format!("base.staging-{pid}-{seq}.ext4"));

        let effective_exclude = config.effective_base_exclude();
        let host_secs = unix_now_ms() / 1000;
        let file_secs = host_secs.saturating_sub(120);
        let index_secs = host_secs.saturating_sub(1);

        // Prepare the staging disk/seed on a blocking worker thread so large
        // repository walks stay off the async executor:
        //   Fast Path 1: Offline host `mke2fs -d` (zero VirtioFS file copies).
        //   Fast Path 2: Single-pass parallel `seed.tar` (replaces hundreds of
        //                thousands of VirtioFS small-file RPCs with 1 sequential read).
        let repo_root = self.settings.repo_root.clone();
        let project_dir = self.project_dir();
        let hide_owned = hide_paths.to_vec();
        let exclude_owned = effective_exclude.clone();
        let clean_src_bg = clean_src.clone();
        let seed_dir_bg = seed_dir.clone();
        let staging_disk_bg = staging_disk.clone();

        let prepacked = tokio::task::spawn_blocking(move || -> Result<bool, WorkspaceError> {
            let mke2fs_disabled = std::env::var_os("MABOX_DISABLE_HOST_MKE2FS")
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            let strategy =
                select_base_disk_seed_strategy(find_host_mke2fs_bin().is_some(), mke2fs_disabled);

            if strategy == BaseDiskSeedStrategy::HostMke2fsPrepacked {
                freeze_cow_directory_with_excludes(
                    &repo_root,
                    &clean_src_bg,
                    &hide_owned,
                    &exclude_owned,
                )?;
                let _ = normalize_frozen_git_for_guest(&clean_src_bg)?;
                if try_pack_base_ext4_host(
                    &clean_src_bg,
                    &staging_disk_bg,
                    DEFAULT_BASE_DISK_BYTES,
                )? {
                    remove_dir_fast(&project_dir, &clean_src_bg);
                    fs::create_dir_all(&seed_dir_bg)?;
                    return Ok(true);
                }
                // `mke2fs -d` declined; reuse the already-scrubbed `clean_src_bg`
                // for single-file `seed.tar` packing.
                fs::create_dir_all(&seed_dir_bg)?;
                pack_dir_to_seed_tar(
                    &clean_src_bg,
                    &seed_dir_bg.join("seed.tar"),
                    &[],
                    &[],
                    file_secs,
                )?;
                remove_dir_fast(&project_dir, &clean_src_bg);
                create_sparse_disk_image(&staging_disk_bg, DEFAULT_BASE_DISK_BYTES)?;
                return Ok(false);
            }

            fs::create_dir_all(&seed_dir_bg)?;
            let seed_tar = seed_dir_bg.join("seed.tar");
            if try_freeze_cow_directory_raw(&repo_root, &clean_src_bg)? {
                let _ = normalize_frozen_git_for_guest(&clean_src_bg)?;
                pack_dir_to_seed_tar(
                    &clean_src_bg,
                    &seed_tar,
                    &hide_owned,
                    &exclude_owned,
                    file_secs,
                )?;
            } else {
                freeze_cow_directory_with_excludes(
                    &repo_root,
                    &clean_src_bg,
                    &hide_owned,
                    &exclude_owned,
                )?;
                let _ = normalize_frozen_git_for_guest(&clean_src_bg)?;
                pack_dir_to_seed_tar(&clean_src_bg, &seed_tar, &[], &[], file_secs)?;
            }
            remove_dir_fast(&project_dir, &clean_src_bg);
            create_sparse_disk_image(&staging_disk_bg, DEFAULT_BASE_DISK_BYTES)?;
            Ok(false)
        })
        .await
        .map_err(|err| WorkspaceError::InvalidState(format!("base disk seed task failed: {err}")));

        let prepacked = match prepacked {
            Ok(Ok(val)) => val,
            Ok(Err(err)) | Err(err) => {
                remove_dir_fast(&self.project_dir(), &clean_src);
                remove_dir_fast(&self.project_dir(), &seed_dir);
                let _ = fs::remove_file(&staging_disk);
                return Err(err);
            }
        };

        let has_warmup = config.runtime.base_warmup_cmd.is_some();
        let builder_sb_id = self.make_sandbox_id("base-init");
        let mounts = vec![
            WorkspaceMountSpec {
                name: "import".to_owned(),
                source: seed_dir.to_string_lossy().into_owned(),
                mount_path: "/mnt/import".to_owned(),
                read_only: true,
                kind: "shadow".to_owned(),
                write_mode: "read_only".to_owned(),
                hide_paths: Vec::new(),
            },
            WorkspaceMountSpec {
                name: "base_out".to_owned(),
                source: staging_disk.to_string_lossy().into_owned(),
                mount_path: "/dev/vdb".to_owned(),
                read_only: false,
                kind: "block".to_owned(),
                write_mode: "read_write".to_owned(),
                hide_paths: Vec::new(),
            },
        ];

        let create_res = self
            .client
            .create_and_start_sandbox(CreateSandboxRequest {
                tenant: self.settings.tenant.clone(),
                sandbox_id: builder_sb_id.clone(),
                template: config.template.clone(),
                image_ref: "/rootfs.ext4".to_owned(),
                vcpu_count: config.effective_vcpu(),
                memory_mib: config.effective_memory_mib(),
                mounts,
                allowed_hosts: if has_warmup {
                    config.network.allow_hosts.clone()
                } else {
                    Vec::new()
                },
                allow_private_ips: has_warmup && config.network.allow_private_ips,
                secrets: if has_warmup {
                    to_secret_bindings(&config.secrets)
                } else {
                    Vec::new()
                },
                idle_evict_secs: if has_warmup { 1800 } else { 60 },
                isolation_class: None,
            })
            .await;

        if let Err(err) = create_res {
            remove_dir_fast(&self.project_dir(), &seed_dir);
            let _ = fs::remove_file(&staging_disk);
            return Err(err);
        }

        let mut env = BTreeMap::new();
        env.insert("MABOX_BASE_COMMIT".to_owned(), base_commit.to_owned());
        env.insert("MABOX_FILE_SECS".to_owned(), file_secs.to_string());
        env.insert("MABOX_INDEX_SECS".to_owned(), index_secs.to_string());
        env.insert(
            "MABOX_BASE_PREPACKED".to_owned(),
            if prepacked { "1" } else { "0" }.to_owned(),
        );
        if let Some(warmup_cmd) = &config.runtime.base_warmup_cmd {
            env.insert("MABOX_BASE_WARMUP_CMD".to_owned(), warmup_cmd.clone());
        }
        let script = concat!(
            "set -e; ",
            "if ! command -v git >/dev/null 2>&1; then echo 'MABOX_GUEST_MISSING_GIT' >&2; exit 127; fi; ",
            "if ! command -v mkfs.ext4 >/dev/null 2>&1; then echo 'MABOX_GUEST_MISSING_MKFS_EXT4' >&2; exit 126; fi; ",
            "blockdev --flushbufs /dev/vdb 2>/dev/null || true; ",
            "echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true; ",
            "mkdir -p /mnt/base_out; ",
            "if [ \"$MABOX_BASE_PREPACKED\" != \"1\" ]; then ",
            "  mkfs.ext4 -q -F -m 0 -O ^has_journal -E lazy_itable_init=1 /dev/vdb; ",
            "  mount -t ext4 -o noatime,nodiratime /dev/vdb /mnt/base_out; ",
            "  date -u -s \"@$MABOX_FILE_SECS\" >/dev/null 2>&1 || true; ",
            "  src=/mnt/mabox_stage; ",
            "  if [ ! -f \"$src/seed.tar\" ] && [ ! -d \"$src/.git\" ] && [ -d /mnt/import ]; then src=/mnt/import; fi; ",
            "  if [ -f \"$src/seed.tar\" ] && command -v tar >/dev/null 2>&1; then ",
            "    tar -xf \"$src/seed.tar\" -C /mnt/base_out; ",
            "  else ",
            "    (cp -dR --preserve=mode,links \"$src\"/. /mnt/base_out/ 2>/dev/null || cp -a \"$src\"/. /mnt/base_out/); ",
            "  fi; ",
            "else ",
            "  mount -t ext4 -o noatime,nodiratime /dev/vdb /mnt/base_out; ",
            "  date -u -s \"@$MABOX_FILE_SECS\" >/dev/null 2>&1 || true; ",
            "fi; ",
            "cd /mnt/base_out; ",
            "git config --global --add safe.directory '*' 2>/dev/null || true; ",
            "if [ -d .git ]; then ",
            "  git -c safe.directory='*' config --bool core.bare false 2>/dev/null || true; ",
            "  git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.fsync=none reset --hard --quiet \"$MABOX_BASE_COMMIT\"; ",
            "  git -c safe.directory='*' -c core.hooksPath=/dev/null clean -fd --quiet; ",
            "  git -c safe.directory='*' config core.untrackedCache true; ",
            "  git -c safe.directory='*' config core.looseCompression 0; ",
            "  git -c safe.directory='*' config core.fsync none; ",
            "  git -c safe.directory='*' config gc.auto 0; ",
            "  git -c safe.directory='*' config maintenance.auto false; ",
            "fi; ",
            "if [ -n \"$MABOX_BASE_WARMUP_CMD\" ]; then ",
            "  /bin/sh -lc \"$MABOX_BASE_WARMUP_CMD\"; ",
            "fi; ",
            "if [ -d .git ]; then ",
            // Advance clock strictly past all copied file mtimes (and <= host - 1s
            // when copy finishes within 118s), eliminating Racy-Git re-hashing on
            // the very first `git status` / `wt step` even for 10k+ file repos!
            "  cur_s=$(date -u +%s); target_s=$MABOX_INDEX_SECS; [ \"$cur_s\" -ge \"$target_s\" ] && target_s=$((cur_s + 2)); ",
            "  date -u -s \"@$target_s\" >/dev/null 2>&1 || true; ",
            "  git -c safe.directory='*' -c core.hooksPath=/dev/null update-index -q --refresh >/dev/null 2>&1 || true; ",
            "  git -c safe.directory='*' -c core.hooksPath=/dev/null status --porcelain >/dev/null 2>&1 || true; ",
            "  git -c safe.directory='*' update-ref refs/mabox/base \"$MABOX_BASE_COMMIT\"; ",
            "fi; ",
            "cd /; ",
            "sync; ",
            "umount /mnt/base_out"
        );

        let exec_res = self
            .client
            .exec(ExecRequest {
                tenant: self.settings.tenant.clone(),
                sandbox_id: builder_sb_id.clone(),
                command: vec!["/bin/sh".to_owned(), "-lc".to_owned(), script.to_owned()],
                cwd: Some("/".to_owned()),
                env,
                timeout_ms: Some(if has_warmup { 1_800_000 } else { 120_000 }),
            })
            .await;

        let _ = self
            .client
            .destroy_sandbox(&self.settings.tenant, &builder_sb_id)
            .await;
        remove_dir_fast(&self.project_dir(), &seed_dir);

        let out = match exec_res {
            Ok(out) => out,
            Err(err) => {
                let _ = fs::remove_file(&staging_disk);
                return Err(err);
            }
        };

        if out.exit_code != 0 {
            let stderr = out.stderr_lossy();
            let _ = fs::remove_file(&staging_disk);
            if stderr.contains("MABOX_GUEST_MISSING_GIT") {
                return Err(WorkspaceError::Git(
                    "guest image does not contain `git` (required by `mabox worktree`); rebuild local artifacts with `mabox init --force` or configure a template/image that includes `git`".to_owned(),
                ));
            }
            if out.exit_code == 126 || stderr.contains("MABOX_GUEST_MISSING_MKFS_EXT4") {
                return Ok(None);
            }
            return Err(WorkspaceError::Git(format!(
                "building base.ext4 failed (exit={}): {stderr}",
                out.exit_code
            )));
        }

        if !has_ext4_superblock(&staging_disk) {
            let _ = fs::remove_file(&staging_disk);
            return Ok(None);
        }

        if let Err(err) = atomic_rename_replace(&staging_disk, base_disk) {
            let _ = fs::remove_file(&staging_disk);
            return Err(err);
        }
        let meta = BaseDiskMeta {
            checked_out_commit: base_commit.to_owned(),
            synced_commits: vec![base_commit.to_owned()],
            hide_paths: hide_paths.to_vec(),
            base_exclude: effective_exclude,
            warmup_cmd: config.runtime.base_warmup_cmd.clone(),
            disk_size_bytes: DEFAULT_BASE_DISK_BYTES,
            updated_at_unix_ms: unix_now_ms(),
            sync_format_version: BASE_DISK_SYNC_FORMAT_VERSION,
        };
        meta.save(base_meta_path)?;
        Ok(Some(meta))
    }

    #[allow(clippy::too_many_arguments)]
    async fn sync_commit_into_base_disk(
        &self,
        config: &WorkspaceConfig,
        base_dir: &Path,
        base_disk: &Path,
        base_meta_path: &Path,
        meta: &mut BaseDiskMeta,
        target_ref: &str,
        target_commit: &str,
        advance_checked_out: bool,
    ) -> Result<bool, WorkspaceError> {
        let legacy_meta = meta.sync_format_version < BASE_DISK_SYNC_FORMAT_VERSION;
        let mut exclude = if legacy_meta {
            Vec::new()
        } else {
            meta.synced_commits.clone()
        };
        if !meta.checked_out_commit.is_empty()
            && !exclude.iter().any(|c| c == &meta.checked_out_commit)
        {
            exclude.push(meta.checked_out_commit.clone());
        }

        let (updated, healed) = match self
            .sync_commit_into_base_disk_attempt(
                config,
                base_dir,
                base_disk,
                target_ref,
                target_commit,
                &exclude,
                advance_checked_out,
            )
            .await
        {
            Ok(updated) => (updated, legacy_meta),
            Err(err) if !exclude.is_empty() && is_base_disk_sync_desync_error(&err) => {
                // Backward-compatible self-heal: if `base-meta.json` lists
                // commits not actually present in `base.ext4`, retry once with
                // a self-contained bundle (zero exclusions) and purge stale
                // entries from `synced_commits`.
                let updated = self
                    .sync_commit_into_base_disk_attempt(
                        config,
                        base_dir,
                        base_disk,
                        target_ref,
                        target_commit,
                        &[],
                        advance_checked_out,
                    )
                    .await?;
                (updated, true)
            }
            Err(err) => return Err(err),
        };

        if healed {
            meta.synced_commits.clear();
            if !advance_checked_out && !meta.checked_out_commit.is_empty() {
                meta.synced_commits.push(meta.checked_out_commit.clone());
            }
        }
        meta.sync_format_version = BASE_DISK_SYNC_FORMAT_VERSION;
        meta.record_commit(target_commit);
        if advance_checked_out {
            target_commit.clone_into(&mut meta.checked_out_commit);
            meta.warmup_cmd.clone_from(&config.runtime.base_warmup_cmd);
        }
        meta.updated_at_unix_ms = unix_now_ms();
        meta.save(base_meta_path)?;
        Ok(updated)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn sync_commit_into_base_disk_attempt(
        &self,
        config: &WorkspaceConfig,
        base_dir: &Path,
        base_disk: &Path,
        target_ref: &str,
        target_commit: &str,
        exclude: &[String],
        advance_checked_out: bool,
    ) -> Result<bool, WorkspaceError> {
        let seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let bundle_path = base_dir.join(format!("delta-{pid}-{seq}.bundle"));

        let has_bundle = export_incremental_bundle(
            &self.settings.repo_root,
            target_ref,
            target_commit,
            exclude,
            &bundle_path,
        )?;

        if !has_bundle && !advance_checked_out {
            return Ok(false);
        }

        self.ensure_daemon_ready().await?;
        let staging_disk = base_dir.join(format!("base.staging-{pid}-{seq}.ext4"));
        clone_base_disk_for_staging(base_disk, &staging_disk)?;

        let run_warmup = advance_checked_out && config.runtime.base_warmup_cmd.is_some();
        let sync_sb_id = self.make_sandbox_id("base-sync");
        let mounts = vec![WorkspaceMountSpec {
            name: "base".to_owned(),
            source: staging_disk.to_string_lossy().into_owned(),
            mount_path: "/repo".to_owned(),
            read_only: false,
            kind: "block".to_owned(),
            write_mode: "read_write".to_owned(),
            hide_paths: Vec::new(),
        }];

        let create_res = self
            .client
            .create_and_start_sandbox(CreateSandboxRequest {
                tenant: self.settings.tenant.clone(),
                sandbox_id: sync_sb_id.clone(),
                template: config.template.clone(),
                image_ref: "/rootfs.ext4".to_owned(),
                vcpu_count: config.effective_vcpu(),
                memory_mib: config.effective_memory_mib(),
                mounts,
                allowed_hosts: if run_warmup {
                    config.network.allow_hosts.clone()
                } else {
                    Vec::new()
                },
                allow_private_ips: run_warmup && config.network.allow_private_ips,
                secrets: if run_warmup {
                    to_secret_bindings(&config.secrets)
                } else {
                    Vec::new()
                },
                idle_evict_secs: if run_warmup { 1800 } else { 60 },
                isolation_class: None,
            })
            .await;
        if let Err(err) = create_res {
            let _ = fs::remove_file(&staging_disk);
            let _ = fs::remove_file(&bundle_path);
            return Err(err);
        }

        let sync_res: Result<(), WorkspaceError> = async {
            if has_bundle {
                let bytes = fs::read(&bundle_path)?;
                self.client
                    .write_guest_file(
                        &self.settings.tenant,
                        &sync_sb_id,
                        "/tmp/mabox-delta.bundle",
                        &bytes,
                    )
                    .await?;
            }
            let mut env = BTreeMap::new();
            let host_secs = unix_now_ms() / 1000;
            env.insert("MABOX_TARGET_COMMIT".to_owned(), target_commit.to_owned());
            env.insert(
                "MABOX_FILE_SECS".to_owned(),
                host_secs.saturating_sub(120).to_string(),
            );
            env.insert(
                "MABOX_INDEX_SECS".to_owned(),
                host_secs.saturating_sub(1).to_string(),
            );
            env.insert(
                "MABOX_HAS_BUNDLE".to_owned(),
                if has_bundle { "1" } else { "0" }.to_owned(),
            );
            env.insert(
                "MABOX_ADVANCE_WT".to_owned(),
                if advance_checked_out { "1" } else { "0" }.to_owned(),
            );
            if target_ref.contains('/') {
                env.insert(
                    "MABOX_REMOTE_REF".to_owned(),
                    format!("refs/remotes/{target_ref}"),
                );
            }
            if run_warmup && let Some(warmup_cmd) = &config.runtime.base_warmup_cmd {
                env.insert("MABOX_BASE_WARMUP_CMD".to_owned(), warmup_cmd.clone());
            }
            let script = concat!(
                "set -e; ",
                "cd /repo; ",
                "if [ \"$MABOX_HAS_BUNDLE\" = \"1\" ]; then ",
                "  git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.fsync=none fetch --quiet --force /tmp/mabox-delta.bundle '+*:refs/mabox/synced/*'; ",
                "  rm -f /tmp/mabox-delta.bundle; ",
                "fi; ",
                "if ! git -c safe.directory='*' cat-file -e \"$MABOX_TARGET_COMMIT^{commit}\" 2>/dev/null; then ",
                "  echo \"mabox: target commit missing in base.ext4: $MABOX_TARGET_COMMIT\" >&2; ",
                "  exit 1; ",
                "fi; ",
                "git -c safe.directory='*' update-ref \"refs/mabox/synced/$MABOX_TARGET_COMMIT\" \"$MABOX_TARGET_COMMIT\"; ",
                "if [ -n \"$MABOX_REMOTE_REF\" ]; then ",
                "  git -c safe.directory='*' update-ref \"$MABOX_REMOTE_REF\" \"$MABOX_TARGET_COMMIT\" 2>/dev/null || true; ",
                "fi; ",
                "if [ \"$MABOX_ADVANCE_WT\" = \"1\" ]; then ",
                "  date -u -s \"@$MABOX_FILE_SECS\" >/dev/null 2>&1 || true; ",
                "  git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.fsync=none reset --hard --quiet \"$MABOX_TARGET_COMMIT\"; ",
                "  git -c safe.directory='*' -c core.hooksPath=/dev/null clean -fd --quiet; ",
                "  if [ -n \"$MABOX_BASE_WARMUP_CMD\" ]; then ",
                "    /bin/sh -lc \"$MABOX_BASE_WARMUP_CMD\"; ",
                "  fi; ",
                "  cur_s=$(date -u +%s); target_s=$MABOX_INDEX_SECS; [ \"$cur_s\" -ge \"$target_s\" ] && target_s=$((cur_s + 2)); ",
                "  date -u -s \"@$target_s\" >/dev/null 2>&1 || true; ",
                "  git -c safe.directory='*' -c core.hooksPath=/dev/null update-index -q --refresh >/dev/null 2>&1 || true; ",
                "  git -c safe.directory='*' -c core.hooksPath=/dev/null status --porcelain >/dev/null 2>&1 || true; ",
                "  git -c safe.directory='*' update-ref refs/mabox/base \"$MABOX_TARGET_COMMIT\"; ",
                "fi; ",
                "cd /; ",
                "sync; ",
                "umount /repo"
            );
            let out = self
                .client
                .exec(ExecRequest {
                    tenant: self.settings.tenant.clone(),
                    sandbox_id: sync_sb_id.clone(),
                    command: vec!["/bin/sh".to_owned(), "-lc".to_owned(), script.to_owned()],
                    cwd: Some("/".to_owned()),
                    env,
                    timeout_ms: Some(if run_warmup { 1_800_000 } else { 120_000 }),
                })
                .await?;
            if out.exit_code != 0 {
                return Err(WorkspaceError::Git(format!(
                    "incremental base.ext4 sync failed: {}",
                    out.stderr_lossy()
                )));
            }
            Ok(())
        }
        .await;

        let _ = self
            .client
            .destroy_sandbox(&self.settings.tenant, &sync_sb_id)
            .await;
        let _ = fs::remove_file(&bundle_path);

        if let Err(err) = sync_res {
            let _ = fs::remove_file(&staging_disk);
            return Err(err);
        }

        if let Err(err) = atomic_rename_replace(&staging_disk, base_disk) {
            let _ = fs::remove_file(&staging_disk);
            return Err(err);
        }
        Ok(true)
    }

    #[allow(clippy::too_many_lines)]
    async fn materialize_worktree_with_options(
        &self,
        name: &str,
        secrets: &BTreeMap<String, SecretSpec>,
        vcpu_count: u8,
        memory_mib: u32,
    ) -> Result<WorktreeRecord, WorkspaceError> {
        let registry = self.load_registry()?;
        let mut record = registry
            .worktrees
            .get(name)
            .cloned()
            .ok_or_else(|| WorkspaceError::NotFound(name.to_owned()))?;

        match record.state {
            WorktreeState::Running => {
                if let Some(sb_id) = &record.sandbox_id
                    && let Ok(Some(live)) =
                        self.client.get_sandbox(&self.settings.tenant, sb_id).await
                {
                    if live.observed == "Running" {
                        return Ok(record);
                    }
                    if live.observed == "Paused" {
                        let _ = self
                            .client
                            .resume_sandbox(&self.settings.tenant, sb_id)
                            .await?;
                        return Ok(record);
                    }
                }
                return Ok(record);
            }
            WorktreeState::Paused => {
                self.ensure_daemon_ready().await?;
                let sb_id = record.sandbox_id.as_deref().ok_or_else(|| {
                    WorkspaceError::InvalidState(format!(
                        "paused worktree `{name}` has no sandbox id"
                    ))
                })?;
                let _ = self
                    .client
                    .resume_sandbox(&self.settings.tenant, sb_id)
                    .await?;
                let updated = self.update_registry(|reg| {
                    let entry = reg
                        .worktrees
                        .get_mut(name)
                        .ok_or_else(|| WorkspaceError::NotFound(name.to_owned()))?;
                    entry.state = WorktreeState::Running;
                    entry.last_activity_unix_ms = unix_now_ms();
                    Ok(entry.clone())
                })?;
                return Ok(updated);
            }
            WorktreeState::Orphaned => {
                return Err(WorkspaceError::InvalidState(format!(
                    "worktree `{name}` is orphaned (backing sandbox was removed); remove it with `mabox wt rm {name} --force`"
                )));
            }
            WorktreeState::Staged => {}
        }

        // Materialize a `Staged` local worktree (either `LocalBlock` `/dev/vdb`
        // or `LocalShadow` `VirtioFS + overlayfs`) into a real microVM.
        self.ensure_daemon_ready().await?;
        let config = self.load_config()?;

        let mut newly_created_disk: Option<PathBuf> = None;
        let mut newly_created_lowerdir: Option<PathBuf> = None;

        // If `LocalBlock` was deferred without a pre-existing `base.ext4`, build
        // `base.ext4` once now and O(1)-clone a per-attempt disk; in `Auto`
        // mode, seamlessly fall back to `LocalShadow` if the guest lacks `mkfs.ext4`.
        if record.mode == WorktreeMode::LocalBlock && record.disk_image.is_none() {
            let attempt_stem = Self::unique_artifact_stem(name);
            let backend_pref = config.effective_storage_backend();
            let target_ref = if record.base_spec == "working-tree" {
                "HEAD"
            } else {
                record.base_spec.as_str()
            };
            let advance_wt = record.base_spec == "working-tree" || record.base_spec == "HEAD";
            if let Some((base_path, meta, _, _)) = self
                .try_prepare_base_disk(
                    &config,
                    backend_pref,
                    &record.hide_paths,
                    target_ref,
                    &record.base_commit,
                    advance_wt,
                    false,
                )
                .await?
            {
                let wt_disk = self
                    .project_dir()
                    .join("disks")
                    .join(format!("{attempt_stem}.ext4"));
                clone_disk_image_cow(&base_path, &wt_disk)?;
                newly_created_disk = Some(wt_disk.clone());
                record.disk_image = Some(wt_disk);
                record.pending_checkout_commit = (meta.checked_out_commit != record.base_commit)
                    .then(|| record.base_commit.clone());
            } else {
                let frozen_lowerdir = self.project_dir().join("bases").join(&attempt_stem);
                let effective_exclude = config.effective_base_exclude();
                freeze_cow_directory_with_excludes(
                    &self.settings.repo_root,
                    &frozen_lowerdir,
                    &record.hide_paths,
                    &effective_exclude,
                )?;
                let normalized_bare = normalize_frozen_git_for_guest(&frozen_lowerdir)?;
                if record.base_spec != "working-tree" || normalized_bare {
                    reset_frozen_dir_to_commit(&frozen_lowerdir, &record.base_commit)?;
                }
                newly_created_lowerdir = Some(frozen_lowerdir.clone());
                record.mode = WorktreeMode::LocalShadow;
                record.frozen_lowerdir = Some(frozen_lowerdir);
                record.host_delta_patch = None;
                record.pending_checkout_commit = None;
            }
        }

        let sandbox_id = self.make_sandbox_id(name);
        let mount = if record.mode == WorktreeMode::LocalBlock {
            let disk_path = record.disk_image.as_ref().ok_or_else(|| {
                WorkspaceError::InvalidState(format!(
                    "block worktree `{name}` is missing disk_image"
                ))
            })?;
            WorkspaceMountSpec {
                name: "repo".to_owned(),
                source: disk_path.to_string_lossy().into_owned(),
                mount_path: record.mount_path.clone(),
                read_only: false,
                kind: "block".to_owned(),
                write_mode: "read_write".to_owned(),
                hide_paths: Vec::new(),
            }
        } else {
            let frozen_lower = record.frozen_lowerdir.as_ref().ok_or_else(|| {
                WorkspaceError::InvalidState(format!(
                    "staged worktree `{name}` is missing frozen_lowerdir"
                ))
            })?;
            // `frozen_lowerdir` is already scrubbed by `freeze_cow_directory`, so
            // passing empty `hide_paths` enables the runtime's zero-clone direct
            // read-only VirtioFS lowerdir path.
            WorkspaceMountSpec {
                name: "repo".to_owned(),
                source: frozen_lower.to_string_lossy().into_owned(),
                mount_path: record.mount_path.clone(),
                read_only: false,
                kind: "shadow".to_owned(),
                write_mode: "ephemeral".to_owned(),
                hide_paths: Vec::new(),
            }
        };

        let mut mounts = vec![mount];
        mounts.extend(record.extra_mounts.clone());
        if let Err(err) = self
            .client
            .create_and_start_sandbox(CreateSandboxRequest {
                tenant: self.settings.tenant.clone(),
                sandbox_id: sandbox_id.clone(),
                template: record.template.clone(),
                image_ref: "/rootfs.ext4".to_owned(),
                vcpu_count,
                memory_mib,
                mounts,
                allowed_hosts: record.allow_hosts.clone(),
                allow_private_ips: record.allow_private_ips,
                secrets: to_secret_bindings(secrets),
                idle_evict_secs: config.runtime.idle_evict_secs,
                isolation_class: record.isolation_class.clone(),
            })
            .await
        {
            if let Some(disk) = newly_created_disk {
                let _ = fs::remove_file(disk);
            }
            if let Some(lower) = newly_created_lowerdir {
                remove_dir_fast(&self.project_dir(), &lower);
            }
            return Err(err);
        }

        // Anchor `refs/mabox/base` inside the guest VM BEFORE replaying any
        // staged agent writes, so `wt diff` isolates strictly agent edits even
        // when the host working tree was dirty at fork time. Destroy the VM on
        // any setup failure so no VM leaks.
        let setup_res: Result<String, WorkspaceError> = async {
            let guest_base_commit = if record.mode == WorktreeMode::LocalBlock {
                if record.pending_checkout_commit.is_none() && record.host_delta_patch.is_none() {
                    // Zero-exec fast path: `base.ext4` already contains exact
                    // Linux ext4 `.git/index`, tuned `.git/config`, and
                    // `refs/mabox/base == base_commit`!
                    record.base_commit.clone()
                } else {
                    self.finalize_block_guest_base(
                        &sandbox_id,
                        &record.mount_path,
                        record.pending_checkout_commit.as_deref(),
                        record.host_delta_patch.as_deref(),
                        &record.base_commit,
                    )
                    .await?
                }
            } else {
                self.anchor_guest_base(&sandbox_id, &record.mount_path, &record.base_commit)
                    .await?
            };

            // Replay pre-VM staged writes/deletes into guest ext4 filesystem.
            if let Some(stage_dir) = &record.stage_dir {
                let store = StageStore::new(stage_dir.clone());
                let entries = store.entries()?;
                for (rel_path, entry) in entries {
                    let guest_path =
                        format!("{}/{rel_path}", record.mount_path.trim_end_matches('/'));
                    match entry {
                        StagedEntry::Write { blob_sha256, .. } => {
                            let data = store.read_blob(&blob_sha256)?;
                            self.client
                                .write_guest_file(
                                    &self.settings.tenant,
                                    &sandbox_id,
                                    &guest_path,
                                    &data,
                                )
                                .await?;
                        }
                        StagedEntry::Delete => {
                            let _ = self
                                .client
                                .exec(ExecRequest {
                                    tenant: self.settings.tenant.clone(),
                                    sandbox_id: sandbox_id.clone(),
                                    command: vec![
                                        "rm".to_owned(),
                                        "-f".to_owned(),
                                        "--".to_owned(),
                                        guest_path,
                                    ],
                                    cwd: Some(record.mount_path.clone()),
                                    env: BTreeMap::new(),
                                    timeout_ms: Some(15_000),
                                })
                                .await?;
                        }
                    }
                }
            }
            Ok(guest_base_commit)
        }
        .await;
        let guest_base_commit = match setup_res {
            Ok(commit) => commit,
            Err(err) => {
                let _ = self
                    .client
                    .destroy_sandbox(&self.settings.tenant, &sandbox_id)
                    .await;
                if let Some(disk) = newly_created_disk {
                    let _ = fs::remove_file(disk);
                }
                if let Some(lower) = newly_created_lowerdir {
                    remove_dir_fast(&self.project_dir(), &lower);
                }
                return Err(err);
            }
        };

        let old_stage_dir = record.stage_dir.take();
        let old_host_delta = record.host_delta_patch.take();

        let commit_res = self.update_registry(|reg| {
            let entry = reg
                .worktrees
                .get_mut(name)
                .ok_or_else(|| WorkspaceError::NotFound(name.to_owned()))?;
            if entry.state == WorktreeState::Running && entry.sandbox_id.is_some() {
                return Ok((entry.clone(), false));
            }
            entry.mode = record.mode;
            if let Some(disk) = &newly_created_disk {
                entry.disk_image = Some(disk.clone());
            }
            if let Some(lower) = &newly_created_lowerdir {
                entry.frozen_lowerdir = Some(lower.clone());
            }
            entry.sandbox_id = Some(sandbox_id.clone());
            entry.state = WorktreeState::Running;
            entry.guest_base_commit = Some(guest_base_commit.clone());
            entry.pending_checkout_commit = None;
            entry.stage_dir = None;
            entry.host_delta_patch = None;
            entry.last_activity_unix_ms = unix_now_ms();
            Ok((entry.clone(), true))
        });
        let (final_record, committed) = match commit_res {
            Ok(pair) => pair,
            Err(err) => {
                let _ = self
                    .client
                    .destroy_sandbox(&self.settings.tenant, &sandbox_id)
                    .await;
                if let Some(disk) = newly_created_disk {
                    let _ = fs::remove_file(disk);
                }
                if let Some(lower) = newly_created_lowerdir {
                    remove_dir_fast(&self.project_dir(), &lower);
                }
                return Err(err);
            }
        };

        if !committed {
            // Another concurrent caller already materialized this worktree;
            // tear down our duplicate sandbox and any freshly created artifacts.
            let _ = self
                .client
                .destroy_sandbox(&self.settings.tenant, &sandbox_id)
                .await;
            if let Some(disk) = newly_created_disk {
                let _ = fs::remove_file(disk);
            }
            if let Some(lower) = newly_created_lowerdir {
                remove_dir_fast(&self.project_dir(), &lower);
            }
            return Ok(final_record);
        }

        // Clean up staging artifacts ONLY AFTER the Running registry entry is durable.
        if let Some(stage_dir) = old_stage_dir {
            let _ = StageStore::new(stage_dir).clear();
        }
        if let Some(patch_path) = old_host_delta {
            let _ = fs::remove_file(patch_path);
        }

        Ok(final_record)
    }

    fn host_delta_patch_path(&self, name: &str) -> PathBuf {
        self.project_dir()
            .join("deltas")
            .join(format!("{name}.patch"))
    }

    async fn capture_merge_snapshot(
        &self,
        worktree: &str,
    ) -> Result<(Option<String>, Option<String>), WorkspaceError> {
        let out = self
            .exec(
                worktree,
                &[
                    "/bin/sh".to_owned(),
                    "-lc".to_owned(),
                    concat!(
                        "set -e; ",
                        "git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c core.fsync=none add -A; ",
                        "head_sha=$(git -c safe.directory='*' rev-parse --verify HEAD 2>/dev/null || true); ",
                        "tree_sha=$(git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c core.fsync=none write-tree); ",
                        "printf 'HEAD=%s\\nTREE=%s\\n' \"$head_sha\" \"$tree_sha\""
                    )
                    .to_owned(),
                ],
                None,
                BTreeMap::new(),
                Some(30_000),
            )
            .await?;
        if out.exit_code != 0 {
            return Err(WorkspaceError::Git(format!(
                "failed to snapshot `{worktree}` before merge: {}",
                out.stderr_lossy()
            )));
        }
        let stdout = out.stdout_lossy();
        let mut head = None;
        let mut tree = None;
        for line in stdout.lines() {
            if let Some(v) = line.trim().strip_prefix("HEAD=")
                && !v.is_empty()
            {
                head = Some(v.to_owned());
            } else if let Some(v) = line.trim().strip_prefix("TREE=")
                && !v.is_empty()
            {
                tree = Some(v.to_owned());
            }
        }
        Ok((head, tree))
    }

    async fn restore_merge_snapshot(
        &self,
        worktree: &str,
        pre_head: Option<&str>,
        pre_tree: Option<&str>,
    ) -> Result<(), WorkspaceError> {
        let mut env = BTreeMap::new();
        if let Some(h) = pre_head {
            env.insert("MABOX_PRE_HEAD".to_owned(), h.to_owned());
        }
        if let Some(t) = pre_tree {
            env.insert("MABOX_PRE_TREE".to_owned(), t.to_owned());
        }
        let _ = self
            .exec(
                worktree,
                &[
                    "/bin/sh".to_owned(),
                    "-lc".to_owned(),
                    concat!(
                        "if [ -n \"${MABOX_PRE_HEAD:-}\" ]; then ",
                        "  git -c safe.directory='*' -c core.hooksPath=/dev/null reset --hard \"$MABOX_PRE_HEAD\" >/dev/null 2>&1 || true; ",
                        "fi; ",
                        "if [ -n \"${MABOX_PRE_TREE:-}\" ]; then ",
                        "  git -c safe.directory='*' -c core.hooksPath=/dev/null read-tree --reset -u \"$MABOX_PRE_TREE\" >/dev/null 2>&1 || true; ",
                        "fi; ",
                        "git -c safe.directory='*' -c core.hooksPath=/dev/null clean -fd >/dev/null 2>&1 || true"
                    )
                    .to_owned(),
                ],
                None,
                env,
                Some(30_000),
            )
            .await?;
        Ok(())
    }

    async fn finalize_block_guest_base(
        &self,
        sandbox_id: &str,
        workdir: &str,
        pending_checkout_commit: Option<&str>,
        host_delta_patch: Option<&Path>,
        fallback_commit: &str,
    ) -> Result<String, WorkspaceError> {
        let mut has_patch = false;
        if let Some(patch_path) = host_delta_patch
            && patch_path.is_file()
        {
            let bytes = fs::read(patch_path)?;
            if !bytes.is_empty() {
                self.client
                    .write_guest_file(
                        &self.settings.tenant,
                        sandbox_id,
                        "/tmp/mabox-host-delta.patch",
                        &bytes,
                    )
                    .await?;
                has_patch = true;
            }
        }

        let mut env = BTreeMap::new();
        env.insert("MABOX_FALLBACK".to_owned(), fallback_commit.to_owned());
        if let Some(target) = pending_checkout_commit {
            env.insert("MABOX_CHECKOUT_COMMIT".to_owned(), target.to_owned());
        }
        env.insert(
            "MABOX_HAS_PATCH".to_owned(),
            if has_patch { "1" } else { "0" }.to_owned(),
        );
        let script = concat!(
            "set -e; ",
            "trap 'rm -f /tmp/mabox-host-delta.patch' EXIT; ",
            "if [ -n \"$MABOX_CHECKOUT_COMMIT\" ]; then ",
            "  git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.fsync=none reset --hard --quiet \"$MABOX_CHECKOUT_COMMIT\"; ",
            "fi; ",
            "if [ \"$MABOX_HAS_PATCH\" = \"1\" ]; then ",
            "  git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.fsync=none apply --whitespace=nowarn /tmp/mabox-host-delta.patch; ",
            "  tmp_idx=/tmp/mabox-base-$$.idx; ",
            "  cp .git/index \"$tmp_idx\" 2>/dev/null || true; ",
            "  GIT_INDEX_FILE=\"$tmp_idx\" git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c core.fsync=none add -A; ",
            "  tree=$(GIT_INDEX_FILE=\"$tmp_idx\" git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.fsync=none write-tree); ",
            "  rm -f \"$tmp_idx\"; ",
            "  base=$(git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.fsync=none -c user.name=mabox -c user.email=mabox@local commit-tree \"$tree\" -p HEAD -m 'mabox base snapshot'); ",
            "else ",
            "  base=$(git -c safe.directory='*' rev-parse HEAD); ",
            "fi; ",
            "git -c safe.directory='*' -c core.fsync=none update-ref refs/mabox/base \"$base\"; ",
            "printf '%s' \"$base\""
        );
        let out = self
            .client
            .exec(ExecRequest {
                tenant: self.settings.tenant.clone(),
                sandbox_id: sandbox_id.to_owned(),
                command: vec!["/bin/sh".to_owned(), "-lc".to_owned(), script.to_owned()],
                cwd: Some(workdir.to_owned()),
                env,
                timeout_ms: Some(60_000),
            })
            .await?;
        if out.exit_code != 0 {
            return Err(WorkspaceError::Git(format!(
                "failed to finalize block guest base: {}",
                out.stderr_lossy()
            )));
        }
        let sha = out.stdout_lossy().trim().to_owned();
        if sha.is_empty() {
            Ok(fallback_commit.to_owned())
        } else {
            Ok(sha)
        }
    }

    async fn anchor_guest_base(
        &self,
        sandbox_id: &str,
        workdir: &str,
        fallback_commit: &str,
    ) -> Result<String, WorkspaceError> {
        let script = concat!(
            "set -e; ",
            "if [ -n \"$MABOX_HOST_UNIX_SECS\" ]; then date -u -s \"@$MABOX_HOST_UNIX_SECS\" >/dev/null 2>&1 || true; fi; ",
            "if ! command -v git >/dev/null 2>&1; then ",
            "  echo 'MABOX_GUEST_MISSING_GIT' >&2; exit 127; ",
            "fi; ",
            "git config --global --add safe.directory '*' 2>/dev/null || true; ",
            "if [ ! -d .git ]; then printf '%s' \"$MABOX_FALLBACK\"; exit 0; fi; ",
            // Cross-OS VirtioFS changes dev/ino/ctime while preserving (mtime, size):
            // `core.checkStat=minimal` + `core.trustctime=false` avoids re-hashing
            // every unchanged file on boot while keeping Racy-Git protection intact.
            "git -c safe.directory='*' config core.checkStat minimal 2>/dev/null || true; ",
            "git -c safe.directory='*' config core.trustctime false 2>/dev/null || true; ",
            "git -c safe.directory='*' config core.untrackedCache true 2>/dev/null || true; ",
            "git -c safe.directory='*' -c core.hooksPath=/dev/null update-index -q --refresh >/dev/null 2>&1 || true; ",
            "dirty=$(git -c safe.directory='*' -c core.hooksPath=/dev/null status --porcelain); ",
            "if [ -z \"$dirty\" ]; then ",
            "  base=$(git -c safe.directory='*' rev-parse HEAD); ",
            "else ",
            "  tmp_idx=/tmp/mabox-base-$$.idx; ",
            "  cp .git/index \"$tmp_idx\" 2>/dev/null || true; ",
            "  GIT_INDEX_FILE=\"$tmp_idx\" git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 add -A; ",
            "  tree=$(GIT_INDEX_FILE=\"$tmp_idx\" git -c safe.directory='*' -c core.hooksPath=/dev/null write-tree); ",
            "  rm -f \"$tmp_idx\"; ",
            "  head_tree=$(git -c safe.directory='*' rev-parse 'HEAD^{tree}'); ",
            "  if [ \"$tree\" = \"$head_tree\" ]; then ",
            "    base=$(git -c safe.directory='*' rev-parse HEAD); ",
            "  else ",
            "    base=$(git -c safe.directory='*' -c core.hooksPath=/dev/null -c user.name=mabox -c user.email=mabox@local commit-tree \"$tree\" -p HEAD -m 'mabox base snapshot'); ",
            "  fi; ",
            "fi; ",
            "git -c safe.directory='*' update-ref refs/mabox/base \"$base\"; ",
            "printf '%s' \"$base\""
        );
        let mut env = BTreeMap::new();
        env.insert("MABOX_FALLBACK".to_owned(), fallback_commit.to_owned());
        // Add +1s buffer so host files written in the same second never trigger
        // Racy-Git index stat re-hashing on Golden-Snapshot-restored VMs.
        let host_unix_secs = (unix_now_ms() / 1000).saturating_add(1);
        env.insert(
            "MABOX_HOST_UNIX_SECS".to_owned(),
            host_unix_secs.to_string(),
        );

        let out = self
            .client
            .exec(ExecRequest {
                tenant: self.settings.tenant.clone(),
                sandbox_id: sandbox_id.to_owned(),
                command: vec!["/bin/sh".to_owned(), "-lc".to_owned(), script.to_owned()],
                cwd: Some(workdir.to_owned()),
                env,
                timeout_ms: Some(30_000),
            })
            .await?;
        if out.exit_code != 0 {
            let stderr = out.stderr_lossy();
            if stderr.contains("MABOX_GUEST_MISSING_GIT") {
                return Err(WorkspaceError::Git(
                    "guest image does not contain `git` (required by `mabox worktree`); rebuild local artifacts with `mabox init --force` or configure a template/image that includes `git`".to_owned(),
                ));
            }
            return Err(WorkspaceError::Git(format!(
                "failed to anchor guest refs/mabox/base: {stderr}"
            )));
        }
        let sha = out.stdout_lossy().trim().to_owned();
        if sha.is_empty() {
            Ok(fallback_commit.to_owned())
        } else {
            Ok(sha)
        }
    }

    async fn extract_guest_patch(
        &self,
        record: &WorktreeRecord,
        base_ref: &str,
    ) -> Result<Vec<u8>, WorkspaceError> {
        let sb_id = record.sandbox_id.as_deref().ok_or_else(|| {
            WorkspaceError::InvalidState(format!(
                "worktree `{}` has no running sandbox",
                record.name
            ))
        })?;
        let mut env = BTreeMap::new();
        env.insert("MABOX_DIFF_BASE".to_owned(), base_ref.to_owned());
        let script = concat!(
            "set -e; ",
            "tmp_idx=/tmp/mabox-export-$$.idx; ",
            "trap 'rm -f \"$tmp_idx\"' EXIT; ",
            "cp .git/index \"$tmp_idx\" 2>/dev/null || GIT_INDEX_FILE=\"$tmp_idx\" git -c safe.directory='*' -c core.hooksPath=/dev/null read-tree \"$MABOX_DIFF_BASE\"; ",
            "GIT_INDEX_FILE=\"$tmp_idx\" git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c core.fsync=none add -A; ",
            "GIT_INDEX_FILE=\"$tmp_idx\" git -c safe.directory='*' -c core.hooksPath=/dev/null diff --cached --binary \"$MABOX_DIFF_BASE\""
        );
        let out = self
            .client
            .exec(ExecRequest {
                tenant: self.settings.tenant.clone(),
                sandbox_id: sb_id.to_owned(),
                command: vec!["/bin/sh".to_owned(), "-lc".to_owned(), script.to_owned()],
                cwd: Some(record.mount_path.clone()),
                env,
                timeout_ms: Some(60_000),
            })
            .await?;
        if out.exit_code != 0 {
            return Err(WorkspaceError::Git(format!(
                "extracting guest diff against `{base_ref}` failed: {}",
                out.stderr_lossy()
            )));
        }
        Ok(out.stdout)
    }

    fn touch_activity(&self, name: &str) -> Result<(), WorkspaceError> {
        let registry = self.load_registry()?;
        let now = unix_now_ms();
        let needs_touch = registry.worktrees.get(name).is_some_and(|entry| {
            now.saturating_sub(entry.last_activity_unix_ms) >= ACTIVITY_TOUCH_INTERVAL_MS
        });
        if !needs_touch {
            return Ok(());
        }
        self.update_registry(|reg| {
            let now = unix_now_ms();
            if let Some(entry) = reg.worktrees.get_mut(name)
                && now.saturating_sub(entry.last_activity_unix_ms) >= ACTIVITY_TOUCH_INTERVAL_MS
            {
                entry.last_activity_unix_ms = now;
            }
            Ok(())
        })
    }

    fn make_sandbox_id(&self, wt_name: &str) -> String {
        let short_repo = &repo_id(&self.settings.repo_root)[..8];
        let sanitized: String = wt_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .take(24)
            .collect();
        let seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed);
        let suffix = unix_now_ms() % 100_000;
        format!("wt-{short_repo}-{sanitized}-{suffix}-{seq}")
    }
}

fn reset_frozen_dir_to_commit(frozen_dir: &Path, commit_sha: &str) -> Result<(), WorkspaceError> {
    let out = std::process::Command::new("git")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.autocrlf=false",
            "-C",
        ])
        .arg(frozen_dir)
        .args(["reset", "--hard", "--quiet", commit_sha])
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(WorkspaceError::Git(format!(
            "failed to checkout `{commit_sha}` inside frozen base: {stderr}"
        )));
    }
    Ok(())
}

fn to_secret_bindings(secrets: &BTreeMap<String, SecretSpec>) -> Vec<WorkspaceSecretBinding> {
    secrets
        .iter()
        .map(|(env_name, spec)| WorkspaceSecretBinding {
            env_name: env_name.clone(),
            secret_ref: spec.secret_ref.clone(),
            allowed_hosts: spec.hosts.clone(),
            placeholder: spec.placeholder.clone(),
        })
        .collect()
}

fn to_repo_relative_if_inside(path: &str, mount_path: &str) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mount_prefix = format!("{}/", mount_path.trim_end_matches('/'));
    if let Some(after) = trimmed.strip_prefix(&mount_prefix) {
        return Some(after.to_owned());
    }
    if trimmed.starts_with('/') {
        return None;
    }
    Some(trimmed.trim_start_matches("./").to_owned())
}

fn to_guest_path(path: &str, mount_path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!(
            "{}/{}",
            mount_path.trim_end_matches('/'),
            trimmed.trim_start_matches("./")
        )
    }
}

fn extract_conflict_paths(unmerged_stdout: &str, apply_stderr: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let mut push_unique = |candidate: &str| {
        let trimmed = candidate.trim();
        if !trimmed.is_empty() && !paths.iter().any(|existing| existing == trimmed) {
            paths.push(trimmed.to_owned());
        }
    };

    for line in unmerged_stdout.lines() {
        push_unique(line);
    }
    for line in apply_stderr.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("U ") {
            push_unique(rest);
        } else if let Some(rest) = trimmed
            .strip_prefix("Applied patch to '")
            .and_then(|s| s.strip_suffix("' with conflicts."))
        {
            push_unique(rest);
        } else if let Some(rest) = trimmed.strip_prefix("error: patch failed: ") {
            if let Some((path, _)) = rest.rsplit_once(':') {
                push_unique(path);
            } else {
                push_unique(rest);
            }
        } else if let Some(rest) = trimmed.strip_prefix("error: ").and_then(|s| {
            s.strip_suffix(": patch does not apply")
                .or_else(|| s.strip_suffix(": does not match index"))
        }) {
            push_unique(rest);
        } else if let Some(pos) = trimmed.find("Merge conflict in ") {
            push_unique(&trimmed[pos + "Merge conflict in ".len()..]);
        }
    }
    paths
}

fn next_unique_id(prefix: &str) -> String {
    let seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{}-{seq}", unix_now_ms())
}

fn hide_paths_covered(existing: &[String], required: &[String]) -> bool {
    required
        .iter()
        .all(|req| existing.iter().any(|item| item == req))
}

fn clone_base_disk_for_staging(src: &Path, dst: &Path) -> Result<(), WorkspaceError> {
    match clone_disk_image_cow(src, dst) {
        Ok(()) => Ok(()),
        #[cfg(test)]
        Err(WorkspaceError::Io(err)) if err.kind() == std::io::ErrorKind::Unsupported => {
            let tmp = crate::registry::unique_sibling_tmp_path(dst);
            fs::copy(src, &tmp)?;
            atomic_rename_replace(&tmp, dst)?;
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn is_base_disk_sync_desync_error(err: &WorkspaceError) -> bool {
    let WorkspaceError::Git(msg) = err else {
        return false;
    };
    msg.contains("lacks these prerequisite commits")
        || msg.contains("target commit missing in base.ext4")
        || msg.contains("Not a valid object name")
        || msg.contains("Could not parse object")
        || msg.contains("bad object")
}

fn collect_base_disk_orphan_paths(base_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(base_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let name = fname.to_string_lossy();
        if is_base_disk_orphan_name(&name) {
            out.push(entry.path());
        }
    }
    out
}

fn acquire_base_disk_lock(lock_path: &Path) -> Result<FileLockGuard, WorkspaceError> {
    acquire_file_lock(
        lock_path,
        Duration::from_secs(60),
        Duration::from_secs(120),
        |p| {
            WorkspaceError::InvalidState(format!(
                "timed out waiting for base disk lock {}",
                p.display()
            ))
        },
    )
}

const fn to_pure_worktree_state(state: WorktreeState) -> PureWorktreeState {
    match state {
        WorktreeState::Staged => PureWorktreeState::Staged,
        WorktreeState::Running => PureWorktreeState::Running,
        WorktreeState::Paused => PureWorktreeState::Paused,
        WorktreeState::Orphaned => PureWorktreeState::Orphaned,
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::BoxFuture;
    use serde_json::Value;

    struct FailingClient;

    impl WorkspaceControlClient for FailingClient {
        fn healthz(&self) -> BoxFuture<'_, bool> {
            Box::pin(async { Ok(true) })
        }

        fn list_sandboxes<'a>(&'a self, _tenant: &'a str) -> BoxFuture<'a, Vec<SandboxInfo>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn get_sandbox<'a>(
            &'a self,
            _tenant: &'a str,
            sandbox_id: &'a str,
        ) -> BoxFuture<'a, Option<SandboxInfo>> {
            let id = sandbox_id.to_owned();
            Box::pin(async move {
                Ok(Some(SandboxInfo {
                    tenant: "default".to_owned(),
                    sandbox: id,
                    observed: "Running".to_owned(),
                    revision: 1,
                    assigned_node: Some("local".to_owned()),
                    checkpoint_id: None,
                }))
            })
        }

        fn create_and_start_sandbox(
            &self,
            _request: CreateSandboxRequest,
        ) -> BoxFuture<'_, SandboxInfo> {
            Box::pin(async { Err(WorkspaceError::ControlPlane("not expected".to_owned())) })
        }

        fn exec(&self, _request: ExecRequest) -> BoxFuture<'_, ExecOutput> {
            Box::pin(async {
                Err(WorkspaceError::ControlPlane(
                    "simulated exec failure".to_owned(),
                ))
            })
        }

        fn pause_sandbox<'a>(
            &'a self,
            _tenant: &'a str,
            _sandbox_id: &'a str,
            _checkpoint_id: &'a str,
        ) -> BoxFuture<'a, SandboxInfo> {
            Box::pin(async { Err(WorkspaceError::ControlPlane("not expected".to_owned())) })
        }

        fn resume_sandbox<'a>(
            &'a self,
            _tenant: &'a str,
            _sandbox_id: &'a str,
        ) -> BoxFuture<'a, SandboxInfo> {
            Box::pin(async { Err(WorkspaceError::ControlPlane("not expected".to_owned())) })
        }

        fn fork_sandbox(&self, _request: ForkSandboxRequest) -> BoxFuture<'_, SandboxInfo> {
            Box::pin(async { Err(WorkspaceError::ControlPlane("not expected".to_owned())) })
        }

        fn restore_sandbox<'a>(
            &'a self,
            _tenant: &'a str,
            _sandbox_id: &'a str,
            _checkpoint_id: &'a str,
        ) -> BoxFuture<'a, SandboxInfo> {
            Box::pin(async { Err(WorkspaceError::ControlPlane("not expected".to_owned())) })
        }

        fn destroy_sandbox<'a>(
            &'a self,
            _tenant: &'a str,
            _sandbox_id: &'a str,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn write_guest_file<'a>(
            &'a self,
            _tenant: &'a str,
            _sandbox_id: &'a str,
            _guest_path: &'a str,
            _bytes: &'a [u8],
        ) -> BoxFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn read_guest_file<'a>(
            &'a self,
            _tenant: &'a str,
            _sandbox_id: &'a str,
            _guest_path: &'a str,
        ) -> BoxFuture<'a, Vec<u8>> {
            Box::pin(async { Err(WorkspaceError::ControlPlane("not expected".to_owned())) })
        }

        fn get_template<'a>(
            &'a self,
            _tenant: &'a str,
            _template_id: &'a str,
        ) -> BoxFuture<'a, Option<TemplateInfo>> {
            Box::pin(async { Ok(None) })
        }

        fn rebuild_template<'a>(
            &'a self,
            _tenant: &'a str,
            _template_id: &'a str,
            _spec: Value,
        ) -> BoxFuture<'a, TemplateInfo> {
            Box::pin(async { Err(WorkspaceError::ControlPlane("not expected".to_owned())) })
        }
    }

    #[tokio::test]
    async fn fork_from_staged_local_block_preserves_none_disk_and_host_delta_survives_rollback() {
        let base = std::env::temp_dir().join(format!(
            "mabox-ws-engine-staged-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let worktrees_root = base.join("worktrees");
        fs::create_dir_all(&repo).expect("mkdir repo");
        fs::create_dir_all(&worktrees_root).expect("mkdir wt");

        let engine = WorkspaceEngine::new(
            FailingClient,
            EngineSettings {
                repo_root: repo.clone(),
                endpoint: "http://127.0.0.1:1".to_owned(),
                tenant: "default".to_owned(),
                worktrees_root: worktrees_root.clone(),
                mabox_bin: None,
                auto_dev: false,
            },
        );

        let stage_dir = engine.project_dir().join("stages").join("parent-blk");
        let delta_path = engine.host_delta_patch_path("parent-blk");
        fs::create_dir_all(delta_path.parent().expect("deltas dir")).expect("mkdir deltas");
        fs::write(&delta_path, b"diff --git a/a.txt b/a.txt\n").expect("write delta");
        StageStore::new(stage_dir.clone())
            .write_file("staged.txt", b"hello", &[])
            .expect("stage file");

        engine
            .update_registry(|reg| {
                reg.worktrees.insert(
                    "parent-blk".to_owned(),
                    WorktreeRecord {
                        name: "parent-blk".to_owned(),
                        sandbox_id: None,
                        state: WorktreeState::Staged,
                        parent_worktree: None,
                        base_spec: "working-tree".to_owned(),
                        base_commit: "0000000000000000000000000000000000000001".to_owned(),
                        guest_base_commit: None,
                        mount_path: "/repo".to_owned(),
                        mode: WorktreeMode::LocalBlock,
                        template: None,
                        vcpu_count: None,
                        memory_mib: None,
                        isolation_class: None,
                        frozen_lowerdir: None,
                        disk_image: None,
                        host_delta_patch: Some(delta_path.clone()),
                        pending_checkout_commit: None,
                        stage_dir: Some(stage_dir.clone()),
                        hide_paths: Vec::new(),
                        allow_hosts: Vec::new(),
                        allow_private_ips: false,
                        extra_mounts: Vec::new(),
                        steps: Vec::new(),
                        last_checkpoint_id: None,
                        last_activity_unix_ms: 1,
                        created_at_unix_ms: 1,
                    },
                );
                Ok(())
            })
            .expect("save reg");

        // Rollback on staged worktree clears stage_dir but MUST preserve host_delta_patch.
        engine
            .rollback("parent-blk", None, None)
            .await
            .expect("rollback staged");
        assert!(
            delta_path.is_file(),
            "host-delta.patch stored outside stage_dir must survive rollback"
        );

        // Fork from staged LocalBlock with `disk_image == None` must keep `child.disk_image == None`.
        let mut opts = ForkOptions::new("child-blk");
        opts.from_worktree = Some("parent-blk".to_owned());
        let forked = engine.fork(opts).await.expect("fork from staged block");
        assert_eq!(forked.worktree.disk_image, None);
        let child_delta = forked
            .worktree
            .host_delta_patch
            .expect("child should copy host_delta_patch");
        assert!(child_delta.is_file());
        assert!(
            !child_delta.starts_with(forked.worktree.stage_dir.as_ref().expect("child stage")),
            "child host_delta_patch must live outside stage_dir"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn remove_without_force_fails_closed_when_diff_errors() {
        let base = std::env::temp_dir().join(format!(
            "mabox-ws-engine-rm-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let worktrees_root = base.join("worktrees");
        fs::create_dir_all(&repo).expect("mkdir repo");
        fs::create_dir_all(&worktrees_root).expect("mkdir wt");

        let engine = WorkspaceEngine::new(
            FailingClient,
            EngineSettings {
                repo_root: repo,
                endpoint: "http://127.0.0.1:1".to_owned(),
                tenant: "default".to_owned(),
                worktrees_root,
                mabox_bin: None,
                auto_dev: false,
            },
        );
        engine
            .update_registry(|reg| {
                reg.worktrees.insert(
                    "running-err".to_owned(),
                    WorktreeRecord {
                        name: "running-err".to_owned(),
                        sandbox_id: Some("sb-err".to_owned()),
                        state: WorktreeState::Running,
                        parent_worktree: None,
                        base_spec: "HEAD".to_owned(),
                        base_commit: "0000000000000000000000000000000000000001".to_owned(),
                        guest_base_commit: Some(
                            "0000000000000000000000000000000000000001".to_owned(),
                        ),
                        mount_path: "/repo".to_owned(),
                        mode: WorktreeMode::LocalShadow,
                        template: None,
                        vcpu_count: None,
                        memory_mib: None,
                        isolation_class: None,
                        frozen_lowerdir: None,
                        disk_image: None,
                        host_delta_patch: None,
                        pending_checkout_commit: None,
                        stage_dir: None,
                        hide_paths: Vec::new(),
                        allow_hosts: Vec::new(),
                        allow_private_ips: false,
                        extra_mounts: Vec::new(),
                        steps: Vec::new(),
                        last_checkpoint_id: None,
                        last_activity_unix_ms: 1,
                        created_at_unix_ms: 1,
                    },
                );
                Ok(())
            })
            .expect("save reg");

        // `diff()` fails via FailingClient -> remove(force=false) MUST fail closed!
        let err = engine
            .remove("running-err", false)
            .await
            .expect_err("remove(force=false) must fail closed on diff error");
        assert!(matches!(err, WorkspaceError::UnpublishedChanges(_)));

        // Registry entry must still exist until --force is passed.
        assert!(
            engine
                .load_registry()
                .expect("reload")
                .worktrees
                .contains_key("running-err")
        );
        engine
            .remove("running-err", true)
            .await
            .expect("remove(force=true) succeeds");

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn sync_commit_into_base_disk_heals_poisoned_meta_and_syncs_bare_sha() {
        use std::sync::{Arc, Mutex};

        struct LocalGitBaseSyncClient {
            guest_repo: PathBuf,
            guest_bundle: PathBuf,
            exec_attempts: Arc<Mutex<Vec<(i32, String)>>>,
        }

        impl WorkspaceControlClient for LocalGitBaseSyncClient {
            fn healthz(&self) -> BoxFuture<'_, bool> {
                Box::pin(async { Ok(true) })
            }

            fn list_sandboxes<'a>(&'a self, _tenant: &'a str) -> BoxFuture<'a, Vec<SandboxInfo>> {
                Box::pin(async { Ok(Vec::new()) })
            }

            fn get_sandbox<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
            ) -> BoxFuture<'a, Option<SandboxInfo>> {
                Box::pin(async { Ok(None) })
            }

            fn create_and_start_sandbox(
                &self,
                request: CreateSandboxRequest,
            ) -> BoxFuture<'_, SandboxInfo> {
                Box::pin(async move {
                    Ok(SandboxInfo {
                        tenant: request.tenant,
                        sandbox: request.sandbox_id,
                        observed: "Running".to_owned(),
                        revision: 1,
                        assigned_node: Some("local".to_owned()),
                        checkpoint_id: None,
                    })
                })
            }

            fn exec(&self, request: ExecRequest) -> BoxFuture<'_, ExecOutput> {
                let guest_repo = self.guest_repo.clone();
                let guest_bundle = self.guest_bundle.clone();
                let attempts = Arc::clone(&self.exec_attempts);
                Box::pin(async move {
                    let raw_script = request.command.last().cloned().unwrap_or_default();
                    let adapted = raw_script
                        .replace("cd /repo;", &format!("cd '{}';", guest_repo.display()))
                        .replace("/tmp/mabox-delta.bundle", &guest_bundle.to_string_lossy())
                        .replace("umount /repo", "true")
                        .replace("sync; ", "true; ");
                    let mut cmd = std::process::Command::new("/bin/sh");
                    cmd.args(["-lc", &adapted]);
                    for (k, v) in request.env {
                        cmd.env(k, v);
                    }
                    let out = cmd.output().map_err(WorkspaceError::Io)?;
                    let exit_code = out.status.code().unwrap_or(1);
                    let stderr_str = String::from_utf8_lossy(&out.stderr).into_owned();
                    attempts
                        .lock()
                        .expect("lock attempts")
                        .push((exit_code, stderr_str));
                    Ok(ExecOutput {
                        exit_code,
                        stdout: out.stdout,
                        stderr: out.stderr,
                    })
                })
            }

            fn pause_sandbox<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
                _checkpoint_id: &'a str,
            ) -> BoxFuture<'a, SandboxInfo> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("not expected".to_owned())) })
            }

            fn resume_sandbox<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
            ) -> BoxFuture<'a, SandboxInfo> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("not expected".to_owned())) })
            }

            fn fork_sandbox(&self, _request: ForkSandboxRequest) -> BoxFuture<'_, SandboxInfo> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("not expected".to_owned())) })
            }

            fn restore_sandbox<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
                _checkpoint_id: &'a str,
            ) -> BoxFuture<'a, SandboxInfo> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("not expected".to_owned())) })
            }

            fn destroy_sandbox<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
            ) -> BoxFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }

            fn write_guest_file<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
                _path: &'a str,
                bytes: &'a [u8],
            ) -> BoxFuture<'a, ()> {
                let dst = self.guest_bundle.clone();
                let payload = bytes.to_vec();
                Box::pin(async move {
                    fs::write(&dst, &payload)?;
                    Ok(())
                })
            }

            fn read_guest_file<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
                _path: &'a str,
            ) -> BoxFuture<'a, Vec<u8>> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("not expected".to_owned())) })
            }

            fn get_template<'a>(
                &'a self,
                _tenant: &'a str,
                _template_id: &'a str,
            ) -> BoxFuture<'a, Option<TemplateInfo>> {
                Box::pin(async { Ok(None) })
            }

            fn rebuild_template<'a>(
                &'a self,
                _tenant: &'a str,
                _template_id: &'a str,
                _spec: Value,
            ) -> BoxFuture<'a, TemplateInfo> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("not expected".to_owned())) })
            }
        }

        let base = std::env::temp_dir().join(format!(
            "mabox-ws-base-heal-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = fs::remove_dir_all(&base);
        let host_repo = base.join("host-repo");
        let guest_repo = base.join("guest-repo");
        let worktrees_root = base.join("worktrees");
        let base_dir = base.join("base-dir");
        fs::create_dir_all(&host_repo).expect("mkdir host_repo");
        fs::create_dir_all(&worktrees_root).expect("mkdir worktrees");
        fs::create_dir_all(&base_dir).expect("mkdir base_dir");

        let run_git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(["-c", "core.hooksPath=/dev/null", "-C"])
                .arg(dir)
                .args(args)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        run_git(&host_repo, &["init", "-q", "-b", "main"]);
        run_git(&host_repo, &["config", "user.email", "test@mabox.local"]);
        run_git(&host_repo, &["config", "user.name", "mabox-test"]);
        fs::write(
            host_repo.join("f.txt"),
            b"c1
",
        )
        .expect("write c1");
        run_git(&host_repo, &["add", "."]);
        run_git(&host_repo, &["commit", "-qm", "c1"]);
        let c1 = run_git(&host_repo, &["rev-parse", "HEAD"]);

        let clone_out = std::process::Command::new("git")
            .args(["clone", "-q"])
            .arg(&host_repo)
            .arg(&guest_repo)
            .output()
            .expect("git clone");
        assert!(clone_out.status.success());

        fs::write(
            host_repo.join("f.txt"),
            b"c2
",
        )
        .expect("write c2");
        run_git(&host_repo, &["commit", "-qam", "c2"]);
        let c2 = run_git(&host_repo, &["rev-parse", "HEAD"]);

        fs::write(
            host_repo.join("f.txt"),
            b"c3
",
        )
        .expect("write c3");
        run_git(&host_repo, &["commit", "-qam", "c3"]);
        let c3 = run_git(&host_repo, &["rev-parse", "HEAD"]);

        fs::write(
            host_repo.join("f.txt"),
            b"c4
",
        )
        .expect("write c4");
        run_git(&host_repo, &["commit", "-qam", "c4"]);
        let c4 = run_git(&host_repo, &["rev-parse", "HEAD"]);

        let base_disk = base_dir.join("base.ext4");
        let base_meta_path = base_dir.join("base-meta.json");
        fs::write(&base_disk, b"fake-ext4-image").expect("seed base.ext4");

        // Legacy base-meta.json (sync_format_version == 0) must not trust poisoned
        // synced_commits entries beyond checked_out_commit.
        let legacy_meta = BaseDiskMeta {
            checked_out_commit: c1.clone(),
            synced_commits: vec![c1.clone(), c2.clone()],
            hide_paths: Vec::new(),
            base_exclude: Vec::new(),
            warmup_cmd: None,
            disk_size_bytes: DEFAULT_BASE_DISK_BYTES,
            updated_at_unix_ms: 1,
            sync_format_version: 0,
        };
        assert!(legacy_meta.contains_commit(&c1));
        assert!(
            !legacy_meta.contains_commit(&c2),
            "legacy sync_format_version=0 metadata must not trust unverified synced_commits"
        );

        // Poison v1 base-meta.json: claim c2 is synced even though guest_repo only has c1.
        let mut meta = BaseDiskMeta {
            checked_out_commit: c1.clone(),
            synced_commits: vec![c1.clone(), c2.clone()],
            hide_paths: Vec::new(),
            base_exclude: Vec::new(),
            warmup_cmd: None,
            disk_size_bytes: DEFAULT_BASE_DISK_BYTES,
            updated_at_unix_ms: 1,
            sync_format_version: BASE_DISK_SYNC_FORMAT_VERSION,
        };
        meta.save(&base_meta_path).expect("save poisoned meta");

        let attempts = Arc::new(Mutex::new(Vec::new()));
        let client = LocalGitBaseSyncClient {
            guest_repo: guest_repo.clone(),
            guest_bundle: base.join("guest-delta.bundle"),
            exec_attempts: Arc::clone(&attempts),
        };
        let engine = WorkspaceEngine::new(
            client,
            EngineSettings {
                repo_root: host_repo.clone(),
                endpoint: "http://127.0.0.1:1".to_owned(),
                tenant: "default".to_owned(),
                worktrees_root,
                mabox_bin: None,
                auto_dev: false,
            },
        );
        let config = WorkspaceConfig::default();

        // Sync bare SHA c3: attempt 1 fails with missing prerequisite c2; attempt 2 heals with full bundle.
        let updated = engine
            .sync_commit_into_base_disk(
                &config,
                &base_dir,
                &base_disk,
                &base_meta_path,
                &mut meta,
                &c3,
                &c3,
                false,
            )
            .await
            .expect("self-healing sync must succeed");
        assert!(updated);
        {
            let recorded = attempts.lock().expect("lock");
            assert_eq!(
                recorded.len(),
                2,
                "expected 2 attempts (failed incremental + self-heal full), got: {recorded:?}"
            );
            assert_ne!(recorded[0].0, 0);
            assert!(
                recorded[0].1.contains("lacks these prerequisite commits"),
                "expected missing prerequisite error on attempt 1, got: {:?}",
                recorded[0].1
            );
            assert_eq!(recorded[1].0, 0);
        }

        // Guest repo must genuinely contain c3 and pin it under refs/mabox/synced/<c3>.
        run_git(
            &guest_repo,
            &["cat-file", "-e", &format!("{c3}^{{commit}}")],
        );
        assert_eq!(
            run_git(
                &guest_repo,
                &["rev-parse", &format!("refs/mabox/synced/{c3}")]
            ),
            c3
        );

        // Healed base-meta.json must drop poisoned c2 and retain [c1, c3].
        let reloaded = BaseDiskMeta::load(&base_meta_path)
            .expect("reload meta")
            .expect("meta present");
        assert_eq!(reloaded.synced_commits, vec![c1.clone(), c3.clone()]);
        assert_eq!(reloaded.sync_format_version, BASE_DISK_SYNC_FORMAT_VERSION);

        // Subsequent incremental sync for bare SHA c4 must succeed in a single attempt.
        attempts.lock().expect("lock").clear();
        let updated_c4 = engine
            .sync_commit_into_base_disk(
                &config,
                &base_dir,
                &base_disk,
                &base_meta_path,
                &mut meta,
                &c4,
                &c4,
                false,
            )
            .await
            .expect("subsequent incremental bare-SHA sync must succeed");
        assert!(updated_c4);
        {
            let recorded = attempts.lock().expect("lock");
            assert_eq!(recorded.len(), 1);
            assert_eq!(recorded[0].0, 0);
        }
        assert_eq!(
            run_git(
                &guest_repo,
                &["rev-parse", &format!("refs/mabox/synced/{c4}")]
            ),
            c4
        );
        // Previously pinned c3 ref must still exist!
        assert_eq!(
            run_git(
                &guest_repo,
                &["rev-parse", &format!("refs/mabox/synced/{c3}")]
            ),
            c3
        );

        // Verify legacy sync_format_version == 0 upgrade path on a fresh guest_repo
        // that only has c1, where base-meta.json falsely claims c2 was synced:
        // syncing bare SHA c2 must succeed in 1 incremental attempt (^c1..c2) and
        // upgrade sync_format_version to BASE_DISK_SYNC_FORMAT_VERSION.
        let c1_seed = base.join("c1-seed");
        fs::create_dir_all(&c1_seed).expect("mkdir c1-seed");
        run_git(&c1_seed, &["init", "-q", "-b", "main"]);
        let b_c1 = base.join("c1-only.bundle");
        assert!(export_incremental_bundle(&host_repo, &c1, &c1, &[], &b_c1).expect("bundle c1"));
        run_git(
            &c1_seed,
            &[
                "fetch",
                "--quiet",
                b_c1.to_str().expect("utf8"),
                "+*:refs/mabox/synced/*",
            ],
        );
        run_git(&c1_seed, &["reset", "--hard", "--quiet", &c1]);

        let legacy_attempts = Arc::new(Mutex::new(Vec::new()));
        let legacy_engine = WorkspaceEngine::new(
            LocalGitBaseSyncClient {
                guest_repo: c1_seed.clone(),
                guest_bundle: base.join("legacy-delta.bundle"),
                exec_attempts: Arc::clone(&legacy_attempts),
            },
            EngineSettings {
                repo_root: host_repo,
                endpoint: "http://127.0.0.1:1".to_owned(),
                tenant: "default".to_owned(),
                worktrees_root: base.join("worktrees-legacy"),
                mabox_bin: None,
                auto_dev: false,
            },
        );
        let legacy_base_dir = base.join("legacy-base-dir");
        fs::create_dir_all(&legacy_base_dir).expect("mkdir legacy base dir");
        let legacy_disk = legacy_base_dir.join("base.ext4");
        let legacy_meta_path = legacy_base_dir.join("base-meta.json");
        fs::write(&legacy_disk, b"fake-ext4").expect("seed legacy disk");
        let mut legacy = BaseDiskMeta {
            checked_out_commit: c1.clone(),
            synced_commits: vec![c1.clone(), c2.clone()],
            hide_paths: Vec::new(),
            base_exclude: Vec::new(),
            warmup_cmd: None,
            disk_size_bytes: DEFAULT_BASE_DISK_BYTES,
            updated_at_unix_ms: 1,
            sync_format_version: 0,
        };
        legacy.save(&legacy_meta_path).expect("save legacy meta");

        let legacy_updated = legacy_engine
            .sync_commit_into_base_disk(
                &config,
                &legacy_base_dir,
                &legacy_disk,
                &legacy_meta_path,
                &mut legacy,
                &c2,
                &c2,
                false,
            )
            .await
            .expect("legacy upgrade sync of poisoned bare SHA c2 must succeed");
        assert!(legacy_updated);
        {
            let recorded = legacy_attempts.lock().expect("lock");
            assert_eq!(
                recorded.len(),
                1,
                "legacy sync should use checked_out_commit-only exclude and succeed on attempt 1: {recorded:?}"
            );
            assert_eq!(recorded[0].0, 0);
        }
        run_git(&c1_seed, &["cat-file", "-e", &format!("{c2}^{{commit}}")]);
        assert!(legacy.contains_commit(&c2));
        assert_eq!(legacy.sync_format_version, BASE_DISK_SYNC_FORMAT_VERSION);

        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn sweep_base_disk_orphans_cleans_staging_artifacts_and_orphan_builder_vms() {
        use std::sync::{Arc, Mutex};

        struct TrackingClient {
            sandboxes: Vec<SandboxInfo>,
            destroyed: Arc<Mutex<Vec<String>>>,
        }

        impl WorkspaceControlClient for TrackingClient {
            fn healthz(&self) -> BoxFuture<'_, bool> {
                Box::pin(async { Ok(true) })
            }
            fn list_sandboxes<'a>(&'a self, _tenant: &'a str) -> BoxFuture<'a, Vec<SandboxInfo>> {
                let sbs = self.sandboxes.clone();
                Box::pin(async move { Ok(sbs) })
            }
            fn get_sandbox<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
            ) -> BoxFuture<'a, Option<SandboxInfo>> {
                Box::pin(async { Ok(None) })
            }
            fn create_and_start_sandbox(
                &self,
                _request: CreateSandboxRequest,
            ) -> BoxFuture<'_, SandboxInfo> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("unused".to_owned())) })
            }
            fn exec(&self, _request: ExecRequest) -> BoxFuture<'_, ExecOutput> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("unused".to_owned())) })
            }
            fn pause_sandbox<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
                _checkpoint_id: &'a str,
            ) -> BoxFuture<'a, SandboxInfo> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("unused".to_owned())) })
            }
            fn resume_sandbox<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
            ) -> BoxFuture<'a, SandboxInfo> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("unused".to_owned())) })
            }
            fn fork_sandbox(&self, _request: ForkSandboxRequest) -> BoxFuture<'_, SandboxInfo> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("unused".to_owned())) })
            }
            fn restore_sandbox<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
                _checkpoint_id: &'a str,
            ) -> BoxFuture<'a, SandboxInfo> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("unused".to_owned())) })
            }
            fn destroy_sandbox<'a>(
                &'a self,
                _tenant: &'a str,
                sandbox_id: &'a str,
            ) -> BoxFuture<'a, ()> {
                let id = sandbox_id.to_owned();
                let destroyed = Arc::clone(&self.destroyed);
                Box::pin(async move {
                    destroyed.lock().expect("lock").push(id);
                    Ok(())
                })
            }
            fn write_guest_file<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
                _guest_path: &'a str,
                _bytes: &'a [u8],
            ) -> BoxFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn read_guest_file<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
                _guest_path: &'a str,
            ) -> BoxFuture<'a, Vec<u8>> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("unused".to_owned())) })
            }
            fn get_template<'a>(
                &'a self,
                _tenant: &'a str,
                _template_id: &'a str,
            ) -> BoxFuture<'a, Option<TemplateInfo>> {
                Box::pin(async { Ok(None) })
            }
            fn rebuild_template<'a>(
                &'a self,
                _tenant: &'a str,
                _template_id: &'a str,
                _spec: Value,
            ) -> BoxFuture<'a, TemplateInfo> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("unused".to_owned())) })
            }
        }

        let base = std::env::temp_dir().join(format!(
            "mabox-ws-orphan-sweep-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let worktrees_root = base.join("worktrees");
        fs::create_dir_all(&repo).expect("mkdir repo");
        fs::create_dir_all(&worktrees_root).expect("mkdir worktrees");

        let short_repo = &repo_id(&repo)[..8];
        let orphan_init = format!("wt-{short_repo}-base-init-12345-1");
        let orphan_sync = format!("wt-{short_repo}-base-sync-12345-2");
        let live_wt = format!("wt-{short_repo}-agent-a-12345-3");
        let other_repo_init = "wt-00000000-base-init-12345-4".to_owned();

        let make_sb = |id: &str| SandboxInfo {
            tenant: "default".to_owned(),
            sandbox: id.to_owned(),
            observed: "Running".to_owned(),
            revision: 1,
            assigned_node: Some("local".to_owned()),
            checkpoint_id: None,
        };
        let destroyed = Arc::new(Mutex::new(Vec::new()));
        let engine = WorkspaceEngine::new(
            TrackingClient {
                sandboxes: vec![
                    make_sb(&orphan_init),
                    make_sb(&orphan_sync),
                    make_sb(&live_wt),
                    make_sb(&other_repo_init),
                ],
                destroyed: Arc::clone(&destroyed),
            },
            EngineSettings {
                repo_root: repo,
                endpoint: "http://127.0.0.1:1".to_owned(),
                tenant: "default".to_owned(),
                worktrees_root,
                mabox_bin: None,
                auto_dev: false,
            },
        );

        let base_dir = engine.project_dir().join("base-disk");
        fs::create_dir_all(base_dir.join("clean-src-74537-2/nested")).expect("mkdir clean-src");
        fs::create_dir_all(base_dir.join(".staging-clean-src-74537-2-1")).expect("mkdir staging");
        fs::create_dir_all(base_dir.join("seed-src-74537-2")).expect("mkdir seed-src");
        fs::write(base_dir.join("base.staging-74537-2.ext4"), b"leaked").expect("write staging");
        fs::write(base_dir.join("delta-74537-2.bundle"), b"leaked").expect("write bundle");
        fs::write(base_dir.join("base-meta.json.tmp.74537.1"), b"{}").expect("write tmp");
        fs::write(base_dir.join("base.ext4"), b"good-base").expect("write base.ext4");
        fs::write(base_dir.join("base-meta.json"), b"{}").expect("write base-meta.json");
        fs::write(base_dir.join("base.lock"), b"pid=1\n").expect("write base.lock");

        engine.sweep_base_disk_orphans(&base_dir).await;

        assert!(!base_dir.join("clean-src-74537-2").exists());
        assert!(!base_dir.join(".staging-clean-src-74537-2-1").exists());
        assert!(!base_dir.join("seed-src-74537-2").exists());
        assert!(!base_dir.join("base.staging-74537-2.ext4").exists());
        assert!(!base_dir.join("delta-74537-2.bundle").exists());
        assert!(!base_dir.join("base-meta.json.tmp.74537.1").exists());
        assert!(base_dir.join("base.ext4").is_file());
        assert!(base_dir.join("base-meta.json").is_file());
        assert!(base_dir.join("base.lock").is_file());

        let killed = destroyed.lock().expect("lock").clone();
        assert!(killed.contains(&orphan_init));
        assert!(killed.contains(&orphan_sync));
        assert!(!killed.contains(&live_wt));
        assert!(!killed.contains(&other_repo_init));

        // Re-running `init --preset node` must deduplicate `base_exclude` and
        // `allow_hosts` rather than appending duplicates or skipping first insert.
        let first = engine
            .init(InitOptions {
                preset: Some(WorkspacePreset::Node),
                ..InitOptions::default()
            })
            .expect("first preset init");
        assert_eq!(
            first
                .config
                .runtime
                .base_exclude
                .iter()
                .filter(|e| e.as_str() == "**/node_modules")
                .count(),
            1
        );
        assert_eq!(
            first
                .config
                .network
                .allow_hosts
                .iter()
                .filter(|h| h.as_str() == "registry.npmjs.org")
                .count(),
            1
        );
        let second = engine
            .init(InitOptions {
                preset: Some(WorkspacePreset::Node),
                ..InitOptions::default()
            })
            .expect("second preset init");
        assert_eq!(
            second.config.runtime.base_exclude,
            first.config.runtime.base_exclude
        );
        assert_eq!(
            second.config.network.allow_hosts,
            first.config.network.allow_hosts
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn cloud_template_storage_backend_fork_and_refresh_base_paths() {
        use std::sync::{Arc, Mutex};

        struct CloudForkClient {
            head_commit: String,
            created: Arc<Mutex<Vec<CreateSandboxRequest>>>,
        }

        impl WorkspaceControlClient for CloudForkClient {
            fn healthz(&self) -> BoxFuture<'_, bool> {
                Box::pin(async { Ok(true) })
            }
            fn list_sandboxes<'a>(&'a self, _tenant: &'a str) -> BoxFuture<'a, Vec<SandboxInfo>> {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn get_sandbox<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
            ) -> BoxFuture<'a, Option<SandboxInfo>> {
                Box::pin(async { Ok(None) })
            }
            fn create_and_start_sandbox(
                &self,
                request: CreateSandboxRequest,
            ) -> BoxFuture<'_, SandboxInfo> {
                let created = Arc::clone(&self.created);
                Box::pin(async move {
                    let tenant = request.tenant.clone();
                    let sandbox = request.sandbox_id.clone();
                    created.lock().expect("lock created").push(request);
                    Ok(SandboxInfo {
                        tenant,
                        sandbox,
                        observed: "Running".to_owned(),
                        revision: 1,
                        assigned_node: Some("cloud-node".to_owned()),
                        checkpoint_id: None,
                    })
                })
            }
            fn exec(&self, _request: ExecRequest) -> BoxFuture<'_, ExecOutput> {
                let sha = self.head_commit.clone();
                Box::pin(async move {
                    Ok(ExecOutput {
                        exit_code: 0,
                        stdout: sha.into_bytes(),
                        stderr: Vec::new(),
                    })
                })
            }
            fn pause_sandbox<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
                _checkpoint_id: &'a str,
            ) -> BoxFuture<'a, SandboxInfo> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("unused".to_owned())) })
            }
            fn resume_sandbox<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
            ) -> BoxFuture<'a, SandboxInfo> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("unused".to_owned())) })
            }
            fn fork_sandbox(&self, _request: ForkSandboxRequest) -> BoxFuture<'_, SandboxInfo> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("unused".to_owned())) })
            }
            fn restore_sandbox<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
                _checkpoint_id: &'a str,
            ) -> BoxFuture<'a, SandboxInfo> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("unused".to_owned())) })
            }
            fn destroy_sandbox<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
            ) -> BoxFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn write_guest_file<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
                _guest_path: &'a str,
                _bytes: &'a [u8],
            ) -> BoxFuture<'a, ()> {
                Box::pin(async { Ok(()) })
            }
            fn read_guest_file<'a>(
                &'a self,
                _tenant: &'a str,
                _sandbox_id: &'a str,
                _guest_path: &'a str,
            ) -> BoxFuture<'a, Vec<u8>> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("unused".to_owned())) })
            }
            fn get_template<'a>(
                &'a self,
                _tenant: &'a str,
                _template_id: &'a str,
            ) -> BoxFuture<'a, Option<TemplateInfo>> {
                Box::pin(async { Ok(None) })
            }
            fn rebuild_template<'a>(
                &'a self,
                _tenant: &'a str,
                _template_id: &'a str,
                _spec: Value,
            ) -> BoxFuture<'a, TemplateInfo> {
                Box::pin(async { Err(WorkspaceError::ControlPlane("unused".to_owned())) })
            }
        }

        let base = std::env::temp_dir().join(format!(
            "mabox-ws-cloud-tmpl-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let worktrees_root = base.join("worktrees");
        fs::create_dir_all(&repo).expect("mkdir repo");
        fs::create_dir_all(&worktrees_root).expect("mkdir worktrees");

        let run_git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(["-c", "core.hooksPath=/dev/null", "-C"])
                .arg(&repo)
                .args(args)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        run_git(&["init", "-q", "-b", "main"]);
        run_git(&["config", "user.email", "test@mabox.local"]);
        run_git(&["config", "user.name", "mabox-test"]);
        fs::write(repo.join("README.md"), b"hello\n").expect("write readme");
        run_git(&["add", "."]);
        run_git(&["commit", "-qm", "init"]);
        let head = run_git(&["rev-parse", "HEAD"]);

        let created = Arc::new(Mutex::new(Vec::new()));
        let local_engine = WorkspaceEngine::new(
            CloudForkClient {
                head_commit: head.clone(),
                created: Arc::clone(&created),
            },
            EngineSettings {
                repo_root: repo.clone(),
                endpoint: "http://127.0.0.1:1".to_owned(),
                tenant: "default".to_owned(),
                worktrees_root: worktrees_root.clone(),
                mabox_bin: None,
                auto_dev: false,
            },
        );

        // 1. Local endpoint + storage_backend = "cloud-template" without template fails closed.
        let mut cfg = WorkspaceConfig {
            default_base: "HEAD".to_owned(),
            template: None,
            ..WorkspaceConfig::default()
        };
        cfg.runtime.storage_backend = StorageBackend::CloudTemplate;
        cfg.save_to_repo(&repo).expect("save cloud-template config");

        let err = local_engine
            .fork(ForkOptions::new("missing-tmpl"))
            .await
            .expect_err("cloud-template without template must fail closed");
        assert!(
            matches!(err, WorkspaceError::Config(_)),
            "expected Config error, got: {err:?}"
        );
        assert!(created.lock().expect("lock").is_empty());

        // 2. Local endpoint + storage_backend = "cloud-template" WITH template takes
        //    CloudTemplate mode (zero host lowerdir/disk) and calls create_and_start_sandbox.
        cfg.template = Some("py-312".to_owned());
        cfg.save_to_repo(&repo).expect("save config with template");
        let cloud_fork = local_engine
            .fork(ForkOptions::new("cloud-local"))
            .await
            .expect("local cloud-template fork must succeed");
        assert_eq!(cloud_fork.worktree.mode, WorktreeMode::CloudTemplate);
        assert_eq!(cloud_fork.worktree.template.as_deref(), Some("py-312"));
        assert_eq!(cloud_fork.worktree.frozen_lowerdir, None);
        assert_eq!(cloud_fork.worktree.disk_image, None);
        assert_eq!(created.lock().expect("lock").len(), 1);

        // 3. `refresh_base` with storage_backend = "cloud-template" returns CloudTemplate no-op,
        //    whereas storage_backend = "overlayfs" returns OverlayFs no-op.
        let rb_cloud = local_engine
            .refresh_base(RefreshBaseOptions::default())
            .await
            .expect("refresh_base cloud-template");
        assert_eq!(rb_cloud.backend, StorageBackend::CloudTemplate);
        assert_eq!(rb_cloud.base_disk_path, None);
        assert_eq!(rb_cloud.checked_out_commit, head);
        assert_eq!(rb_cloud.synced_commits, 0);
        assert!(!rb_cloud.rebuilt);
        assert!(!rb_cloud.incremental_updated);

        cfg.runtime.storage_backend = StorageBackend::OverlayFs;
        cfg.save_to_repo(&repo).expect("save overlayfs config");
        let rb_overlay = local_engine
            .refresh_base(RefreshBaseOptions::default())
            .await
            .expect("refresh_base overlayfs");
        assert_eq!(rb_overlay.backend, StorageBackend::OverlayFs);
        assert_eq!(rb_overlay.base_disk_path, None);
        assert_eq!(rb_overlay.checked_out_commit, head);

        // 4. Remote endpoint + storage_backend = "auto" without template still boots
        //    in CloudTemplate mode (force_cloud_template == false, selected_template == None).
        cfg.runtime.storage_backend = StorageBackend::Auto;
        cfg.template = None;
        cfg.save_to_repo(&repo).expect("save auto config");
        let remote_engine = WorkspaceEngine::new(
            CloudForkClient {
                head_commit: head,
                created: Arc::clone(&created),
            },
            EngineSettings {
                repo_root: repo,
                endpoint: "https://api.mabox.example".to_owned(),
                tenant: "default".to_owned(),
                worktrees_root,
                mabox_bin: None,
                auto_dev: false,
            },
        );
        let remote_fork = remote_engine
            .fork(ForkOptions::new("remote-auto"))
            .await
            .expect("remote auto fork without template must succeed");
        assert_eq!(remote_fork.worktree.mode, WorktreeMode::CloudTemplate);
        assert_eq!(remote_fork.worktree.template, None);
        assert_eq!(created.lock().expect("lock").len(), 2);

        let _ = fs::remove_dir_all(&base);
    }
}
