//! Core orchestration engine for Isolated Agent Worktrees (`mabox-workspace`).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::WorkspaceError;
use crate::client::{
    CreateSandboxRequest, ExecOutput, ExecRequest, ForkSandboxRequest, SandboxInfo, TemplateInfo,
    WorkspaceControlClient, WorkspaceMountSpec, WorkspaceSecretBinding,
};
use crate::config::{
    DEFAULT_MAX_PATCH_BYTES, SecretSpec, WorkspaceConfig, default_worktrees_dir, repo_id,
};
use crate::daemon::{ensure_local_dev, is_local_endpoint};
use crate::git::{
    HostBranchPublishResult, StageStore, StagedEntry, discover_repo_root, export_commit_delta,
    export_host_working_tree_delta, fetch_remote_ref, freeze_cow_directory,
    publish_patch_to_host_branch, publish_patch_to_host_working_tree, remove_dir_fast,
    resolve_commit,
};
use crate::patch::{PatchSummary, validate_patch};
use crate::registry::{
    StepRecord, WorktreeMode, WorktreeRecord, WorktreeRegistry, WorktreeState,
    validate_worktree_name,
};

static REQ_SEQ: AtomicU64 = AtomicU64::new(1);

/// Minimum interval between `state.json` `last_activity_unix_ms` flushes on the
/// hot `exec` path so back-to-back commands avoid redundant disk rewrites.
const ACTIVITY_TOUCH_INTERVAL_MS: u64 = 5_000;

/// Options for [`WorkspaceEngine::init`].
#[derive(Clone, Debug, Default)]
pub struct InitOptions {
    pub template: Option<String>,
    pub test_cmd: Option<String>,
    pub default_base: Option<String>,
    pub publish_branch_prefix: Option<String>,
    pub idle_evict_secs: Option<u64>,
    pub extra_hide: Vec<String>,
    pub allow_hosts: Vec<String>,
}

/// Result returned by [`WorkspaceEngine::init`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InitResult {
    pub repo_root: PathBuf,
    pub config_path: PathBuf,
    pub config: WorkspaceConfig,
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
    pub secrets: BTreeMap<String, SecretSpec>,
    pub extra_hide: Vec<String>,
    pub include_default_hides: bool,
    pub vcpu_count: u8,
    pub memory_mib: u32,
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
            secrets: BTreeMap::new(),
            extra_hide: Vec::new(),
            include_default_hides: true,
            vcpu_count: 1,
            memory_mib: 512,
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

    fn save_registry(&self, registry: &WorktreeRegistry) -> Result<(), WorkspaceError> {
        let _ = registry.save(&self.settings.worktrees_root)?;
        Ok(())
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
        if !opts.extra_hide.is_empty() {
            config.shadow.hide = config.effective_hide_paths(true, &opts.extra_hide);
        }
        for host in opts.allow_hosts {
            if !config.network.allow_hosts.contains(&host) {
                config.network.allow_hosts.push(host);
            }
        }

        let config_path = config.save_to_repo(&self.settings.repo_root)?;
        Ok(InitResult {
            repo_root: self.settings.repo_root.clone(),
            config_path,
            config,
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
        let mut registry = self.load_registry()?;

        if registry.worktrees.contains_key(&opts.name) {
            return Err(WorkspaceError::AlreadyExists(format!(
                "worktree `{}` already exists",
                opts.name
            )));
        }

        let now = unix_now_ms();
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
            let parent = registry
                .worktrees
                .get(parent_name)
                .cloned()
                .ok_or_else(|| WorkspaceError::NotFound(parent_name.clone()))?;

            let mut child = if parent.state == WorktreeState::Staged {
                // Both stay zero-RAM until first exec; O(1) clone frozen base + stage store.
                let child_lower = self.project_dir().join("bases").join(&opts.name);
                let child_stage = self.project_dir().join("stages").join(&opts.name);
                if let Some(parent_lower) = &parent.frozen_lowerdir {
                    freeze_cow_directory(parent_lower, &child_lower, &effective_hide)?;
                }
                if let Some(parent_stage) = &parent.stage_dir
                    && parent_stage.exists()
                {
                    freeze_cow_directory(parent_stage, &child_stage, &[])?;
                }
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
                    frozen_lowerdir: Some(child_lower),
                    stage_dir: Some(child_stage),
                    hide_paths: effective_hide,
                    allow_hosts,
                    allow_private_ips: config.network.allow_private_ips,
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
                    cp_id.clone()
                } else {
                    parent.last_checkpoint_id.clone().ok_or_else(|| {
                        WorkspaceError::InvalidState(format!(
                            "paused parent worktree `{parent_name}` has no checkpoint id"
                        ))
                    })?
                };

                if let Some(parent_entry) = registry.worktrees.get_mut(parent_name)
                    && parent.state == WorktreeState::Running
                {
                    parent_entry.last_checkpoint_id = Some(cp_id);
                }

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
                    frozen_lowerdir: parent.frozen_lowerdir.clone(),
                    stage_dir: None,
                    hide_paths: effective_hide,
                    allow_hosts,
                    allow_private_ips: config.network.allow_private_ips,
                    steps: parent.steps.clone(),
                    last_checkpoint_id: None,
                    last_activity_unix_ms: now,
                    created_at_unix_ms: now,
                }
            };

            registry.worktrees.insert(opts.name.clone(), child.clone());
            self.save_registry(&registry)?;

            let mut initial_exec_output = None;
            if opts.eager || opts.initial_exec.is_some() {
                child = self
                    .materialize_worktree_with_options(
                        &opts.name,
                        &merged_secrets,
                        opts.vcpu_count,
                        opts.memory_mib,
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

        if is_local {
            let frozen_lowerdir = self.project_dir().join("bases").join(&opts.name);
            let stage_dir = self.project_dir().join("stages").join(&opts.name);
            freeze_cow_directory(&self.settings.repo_root, &frozen_lowerdir, &effective_hide)?;

            // When branching from an explicit Git ref (e.g. `origin/main` or `HEAD`),
            // reset ONLY tracked files inside the private frozen CoW directory while
            // preserving warm ignored dependencies (`node_modules`, `target/`, etc.).
            if base_spec != "working-tree" {
                reset_frozen_dir_to_commit(&frozen_lowerdir, &base_commit)?;
            }

            let record = WorktreeRecord {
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
                frozen_lowerdir: Some(frozen_lowerdir),
                stage_dir: Some(stage_dir),
                hide_paths: effective_hide,
                allow_hosts,
                allow_private_ips: config.network.allow_private_ips,
                steps: Vec::new(),
                last_checkpoint_id: None,
                last_activity_unix_ms: now,
                created_at_unix_ms: now,
            };

            registry.worktrees.insert(opts.name.clone(), record.clone());
            self.save_registry(&registry)?;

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
                self.materialize_worktree_with_options(
                    &opts.name,
                    &merged_secrets,
                    opts.vcpu_count,
                    opts.memory_mib,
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

        // Cloud template mode: boot remote sandbox from ADR-011 Template and
        // inject any host delta cleanly.
        let sandbox_id = self.make_sandbox_id(&opts.name);
        let secret_bindings = to_secret_bindings(&merged_secrets);
        let _ = self
            .client
            .create_and_start_sandbox(CreateSandboxRequest {
                tenant: self.settings.tenant.clone(),
                sandbox_id: sandbox_id.clone(),
                template: selected_template.clone(),
                image_ref: "/rootfs.ext4".to_owned(),
                vcpu_count: opts.vcpu_count,
                memory_mib: opts.memory_mib,
                mounts: Vec::new(),
                allowed_hosts: allow_hosts.clone(),
                allow_private_ips: config.network.allow_private_ips,
                secrets: secret_bindings,
                idle_evict_secs: config.runtime.idle_evict_secs,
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
            frozen_lowerdir: None,
            stage_dir: None,
            hide_paths: effective_hide,
            allow_hosts,
            allow_private_ips: config.network.allow_private_ips,
            steps: Vec::new(),
            last_checkpoint_id: None,
            last_activity_unix_ms: now,
            created_at_unix_ms: now,
        };
        registry.worktrees.insert(opts.name.clone(), record.clone());
        self.save_registry(&registry)?;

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
            let mut mutated = false;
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
                    mutated = true;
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
                    created_at_unix_ms: record.created_at_unix_ms,
                });
            }
            if mutated {
                let _ = reg.save(&self.settings.worktrees_root);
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
        if ensure_running {
            let config = self.load_config()?;
            return self
                .materialize_worktree_with_options(name, &config.secrets, 1, 512)
                .await;
        }
        let registry = self.load_registry()?;
        registry
            .worktrees
            .get(name)
            .cloned()
            .ok_or_else(|| WorkspaceError::NotFound(name.to_owned()))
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
            && let (Some(lower), Some(stage_dir)) = (&record.frozen_lowerdir, &record.stage_dir)
        {
            let store = StageStore::new(stage_dir.clone());
            return store.read_file(lower, &rel, &record.hide_paths);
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
            let store = StageStore::new(stage_dir.clone());
            store.delete_file(record.frozen_lowerdir.as_deref(), &rel, &record.hide_paths)?;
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
            "git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 add -A; ",
            "git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c gc.auto=0 -c maintenance.auto=false -c user.name=mabox-worktree -c user.email=worktree@mabox.local ",
            "commit -q --allow-empty -m \"$MABOX_STEP_MSG\"; ",
            "sha=$(git -c safe.directory='*' rev-parse HEAD); ",
            "git -c safe.directory='*' update-ref \"$MABOX_WT_REF\" \"$sha\"; ",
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

        let mut registry = self.load_registry()?;
        let entry = registry
            .worktrees
            .get_mut(name)
            .ok_or_else(|| WorkspaceError::NotFound(name.to_owned()))?;
        let step_index = u64::try_from(entry.steps.len() + 1).unwrap_or(u64::MAX);
        let step = StepRecord {
            step_index,
            commit_sha,
            message: message.to_owned(),
            created_at_unix_ms: unix_now_ms(),
            vm_checkpoint_id: vm_cp_id.clone(),
        };
        entry.steps.push(step.clone());
        if let Some(cp_id) = vm_cp_id {
            entry.last_checkpoint_id = Some(cp_id);
        }
        entry.last_activity_unix_ms = unix_now_ms();
        self.save_registry(&registry)?;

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
        if let Some(cp_id) = vm_checkpoint_id {
            let record = self.get_worktree(name, false).await?;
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
            let mut registry = self.load_registry()?;
            if let Some(entry) = registry.worktrees.get_mut(name) {
                entry.state = WorktreeState::Running;
                entry.last_checkpoint_id = Some(cp_id.to_owned());
                entry.last_activity_unix_ms = unix_now_ms();
                self.save_registry(&registry)?;
            }
            return Ok(cp_id.to_owned());
        }

        let record = self.get_worktree(name, false).await?;
        if record.state == WorktreeState::Staged {
            if let Some(stage_dir) = &record.stage_dir {
                StageStore::new(stage_dir.clone()).clear()?;
            }
            return Ok(record.base_commit);
        }

        let running = self.get_worktree(name, true).await?;
        let target_sha = if let Some(explicit) = step_ref {
            explicit.to_owned()
        } else if running.steps.len() >= 2 {
            running.steps[running.steps.len() - 2].commit_sha.clone()
        } else {
            running
                .guest_base_commit
                .clone()
                .unwrap_or_else(|| "refs/mabox/base".to_owned())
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

        let mut registry = self.load_registry()?;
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
            self.save_registry(&registry)?;
        }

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
            && let (Some(lower), Some(stage_dir)) = (&record.frozen_lowerdir, &record.stage_dir)
        {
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
            "trap 'rm -f /tmp/mabox-merge.patch' EXIT; git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 add -A && git -c safe.directory='*' -c core.hooksPath=/dev/null apply --3way --whitespace=nowarn /tmp/mabox-merge.patch"
        } else {
            apply_env.insert("MABOX_MERGE_MSG".to_owned(), merge_msg.clone());
            apply_env.insert("MABOX_WT_REF".to_owned(), format!("refs/mabox/wt/{target}"));
            // Single-exec apply + step commit avoids a redundant full-tree
            // `git add -A` pass and extra HTTP roundtrip on large repos.
            concat!(
                "trap 'rm -f /tmp/mabox-merge.patch' EXIT; ",
                "git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 add -A && ",
                "git -c safe.directory='*' -c core.hooksPath=/dev/null apply --3way --whitespace=nowarn /tmp/mabox-merge.patch || exit $?; ",
                "git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 add -A && ",
                "git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c gc.auto=0 -c maintenance.auto=false -c user.name=mabox-worktree -c user.email=worktree@mabox.local commit -q --allow-empty -m \"$MABOX_MERGE_MSG\" && ",
                "sha=$(git -c safe.directory='*' rev-parse HEAD) && ",
                "git -c safe.directory='*' update-ref \"$MABOX_WT_REF\" \"$sha\" && ",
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

        if apply_out.exit_code != 0 {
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

        let step_commit = if verify {
            let config = self.load_config()?;
            if let Some(test_cmd) = config.test_cmd {
                let test_out = self
                    .exec(
                        target,
                        &["/bin/sh".to_owned(), "-lc".to_owned(), test_cmd],
                        None,
                        BTreeMap::new(),
                        Some(300_000),
                    )
                    .await?;
                if test_out.exit_code != 0 {
                    let combined =
                        format!("{}{}", test_out.stdout_lossy(), test_out.stderr_lossy());
                    return Ok(MergeResult {
                        status: MergeStatus::VerifyFailed,
                        target: target.to_owned(),
                        source: source.to_owned(),
                        step_commit: None,
                        conflicts: Vec::new(),
                        verify_exit_code: Some(test_out.exit_code),
                        verify_output: Some(combined),
                    });
                }
            }
            self.step(target, &merge_msg, false).await?.commit_sha
        } else {
            let sha = apply_out.stdout_lossy().trim().to_owned();
            let mut registry = self.load_registry()?;
            if let Some(entry) = registry.worktrees.get_mut(target) {
                let step_index = u64::try_from(entry.steps.len() + 1).unwrap_or(u64::MAX);
                entry.steps.push(StepRecord {
                    step_index,
                    commit_sha: sha.clone(),
                    message: merge_msg,
                    created_at_unix_ms: unix_now_ms(),
                    vm_checkpoint_id: None,
                });
                entry.last_activity_unix_ms = unix_now_ms();
                self.save_registry(&registry)?;
            }
            sha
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
        if target_commit == record.base_commit {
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
        if delta.is_empty() {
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

        let out = self
            .exec(
                name,
                &[
                    "/bin/sh".to_owned(),
                    "-lc".to_owned(),
                    "git -c safe.directory='*' -c core.hooksPath=/dev/null add -A && git -c safe.directory='*' -c core.hooksPath=/dev/null apply --3way --whitespace=nowarn /tmp/mabox-sync.patch; rc=$?; rm -f /tmp/mabox-sync.patch; exit $rc".to_owned(),
                ],
                None,
                BTreeMap::new(),
                Some(60_000),
            )
            .await?;
        if out.exit_code != 0 {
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
            let combined_sync_output = format!("{}\n{}", out.stdout_lossy(), out.stderr_lossy());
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

        let step = self
            .step(name, &format!("sync from `{from_ref}`"), false)
            .await?;
        let mut registry = self.load_registry()?;
        if let Some(entry) = registry.worktrees.get_mut(name) {
            entry.base_commit = target_commit;
            entry.last_activity_unix_ms = unix_now_ms();
            self.save_registry(&registry)?;
        }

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
        let mut registry = self.load_registry()?;
        let record = registry
            .worktrees
            .get(name)
            .cloned()
            .ok_or_else(|| WorkspaceError::NotFound(name.to_owned()))?;

        if !force && record.state != WorktreeState::Orphaned {
            let dirty = match record.state {
                WorktreeState::Staged => record
                    .stage_dir
                    .as_ref()
                    .is_some_and(|dir| StageStore::new(dir.clone()).is_dirty().unwrap_or(false)),
                WorktreeState::Running | WorktreeState::Paused => {
                    if let Ok(diff_res) = self.diff(name, DiffOptions::default()).await {
                        !diff_res.summary.is_empty()
                    } else {
                        false
                    }
                }
                WorktreeState::Orphaned => false,
            };
            if dirty {
                return Err(WorkspaceError::UnpublishedChanges(format!(
                    "worktree `{name}` has unpublished source changes; publish first or pass --force"
                )));
            }
        }

        if let Some(sb_id) = &record.sandbox_id {
            let _ = self
                .client
                .destroy_sandbox(&self.settings.tenant, sb_id)
                .await;
        }

        let project_dir = self.project_dir();
        if let Some(stage_dir) = &record.stage_dir
            && stage_dir.exists()
        {
            remove_dir_fast(&project_dir, stage_dir);
        }

        // Remove frozen lowerdir only if no other remaining worktree shares it.
        registry.worktrees.remove(name);
        if let Some(lower) = &record.frozen_lowerdir {
            let still_referenced = registry
                .worktrees
                .values()
                .any(|other| other.frozen_lowerdir.as_ref() == Some(lower));
            if !still_referenced && lower.exists() {
                remove_dir_fast(&project_dir, lower);
            }
        }

        self.save_registry(&registry)?;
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

    #[allow(clippy::too_many_lines)]
    async fn materialize_worktree_with_options(
        &self,
        name: &str,
        secrets: &BTreeMap<String, SecretSpec>,
        vcpu_count: u8,
        memory_mib: u32,
    ) -> Result<WorktreeRecord, WorkspaceError> {
        let mut registry = self.load_registry()?;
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
                record.state = WorktreeState::Running;
                record.last_activity_unix_ms = unix_now_ms();
                registry.worktrees.insert(name.to_owned(), record.clone());
                self.save_registry(&registry)?;
                return Ok(record);
            }
            WorktreeState::Orphaned => {
                return Err(WorkspaceError::InvalidState(format!(
                    "worktree `{name}` is orphaned (backing sandbox was removed); remove it with `mabox wt rm {name} --force`"
                )));
            }
            WorktreeState::Staged => {}
        }

        // Materialize a `Staged` local shadow worktree into a real microVM.
        self.ensure_daemon_ready().await?;
        let config = self.load_config()?;
        let frozen_lower = record.frozen_lowerdir.as_ref().ok_or_else(|| {
            WorkspaceError::InvalidState(format!(
                "staged worktree `{name}` is missing frozen_lowerdir"
            ))
        })?;
        let sandbox_id = self.make_sandbox_id(name);
        let mount = WorkspaceMountSpec {
            name: "repo".to_owned(),
            source: frozen_lower.to_string_lossy().into_owned(),
            mount_path: record.mount_path.clone(),
            read_only: false,
            kind: "shadow".to_owned(),
            write_mode: "ephemeral".to_owned(),
            hide_paths: record.hide_paths.clone(),
        };

        let _ = self
            .client
            .create_and_start_sandbox(CreateSandboxRequest {
                tenant: self.settings.tenant.clone(),
                sandbox_id: sandbox_id.clone(),
                template: record.template.clone(),
                image_ref: "/rootfs.ext4".to_owned(),
                vcpu_count,
                memory_mib,
                mounts: vec![mount],
                allowed_hosts: record.allow_hosts.clone(),
                allow_private_ips: record.allow_private_ips,
                secrets: to_secret_bindings(secrets),
                idle_evict_secs: config.runtime.idle_evict_secs,
            })
            .await?;

        // Anchor `refs/mabox/base` inside the guest VM's private overlay BEFORE
        // replaying any staged agent writes, so `wt diff` isolates strictly
        // agent edits even when the host working tree was dirty at fork time.
        // Destroy the newly created VM if post-boot setup fails so no VM leaks.
        let setup_res: Result<String, WorkspaceError> = async {
            let guest_base_commit = self
                .anchor_guest_base(&sandbox_id, &record.mount_path, &record.base_commit)
                .await?;

            // Replay pre-VM staged writes/deletes into guest ext4 upperdir.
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
                store.clear()?;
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
                return Err(err);
            }
        };

        record.sandbox_id = Some(sandbox_id);
        record.state = WorktreeState::Running;
        record.guest_base_commit = Some(guest_base_commit);
        record.stage_dir = None;
        record.last_activity_unix_ms = unix_now_ms();
        registry.worktrees.insert(name.to_owned(), record.clone());
        self.save_registry(&registry)?;

        Ok(record)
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
            "GIT_INDEX_FILE=\"$tmp_idx\" git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 add -A; ",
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
        let mut registry = self.load_registry()?;
        let now = unix_now_ms();
        if let Some(entry) = registry.worktrees.get_mut(name)
            && now.saturating_sub(entry.last_activity_unix_ms) >= ACTIVITY_TOUCH_INTERVAL_MS
        {
            entry.last_activity_unix_ms = now;
            self.save_registry(&registry)?;
        }
        Ok(())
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

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
