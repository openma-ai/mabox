//! Isolated Agent Worktree (`mabox-workspace`), an upper-layer application
//! over `mabox`'s public HTTP API and standard Git (RFC-0002).
//!
//! Strictly decoupled from `mabox-storage`, `mabox-node`, `mabox-firecracker`,
//! and `mabox-control` internals.

#![forbid(unsafe_code)]

pub mod client;
pub mod config;
pub mod daemon;
pub mod engine;
pub mod git;
pub mod patch;
pub mod registry;

use std::fmt;
use std::io;
use std::path::PathBuf;

pub use client::{
    BoxFuture, CreateSandboxRequest, ExecOutput, ExecRequest, ForkSandboxRequest, SandboxInfo,
    TemplateInfo, WorkspaceControlClient, WorkspaceMountSpec, WorkspaceSecretBinding,
};
pub use config::{
    DEFAULT_BASE_DISK_BYTES, DEFAULT_BASE_SPEC, DEFAULT_HIDE_PATHS, DEFAULT_IDLE_EVICT_SECS,
    DEFAULT_MAX_PATCH_BYTES, DEFAULT_MEMORY_MIB, DEFAULT_PUBLISH_BRANCH_PREFIX, DEFAULT_VCPU_COUNT,
    DEFAULT_WORKDIR, NetworkConfig, ResolvedWorkspacePreset, RuntimeConfig, SecretSpec,
    ShadowConfig, StorageBackend, WORKSPACE_CONFIG_REL_PATH, WorkspaceConfig, WorkspacePreset,
    default_mabox_home, default_worktrees_dir, normalize_base_exclude_entry, parse_workspace_toml,
    render_workspace_toml, repo_id, resolve_workspace_preset,
};
pub use daemon::{
    DEFAULT_AUTO_DEV_IDLE_EXIT_SECS, ensure_local_dev, is_local_endpoint, local_bind_addr,
};
pub use engine::{
    DiffOptions, DiffResult, EngineSettings, ForkOptions, ForkResult, InitOptions, InitResult,
    MergeResult, MergeStatus, PublishMode, PublishOptions, PublishResult, RefreshBaseOptions,
    RefreshBaseResult, WorkspaceEngine, WorktreeStatusView,
};
pub use git::{
    HostBranchPublishResult, StageStore, StagedEntry, clone_disk_image_cow,
    create_sparse_disk_image, discover_repo_root, export_commit_delta,
    export_host_working_tree_delta, export_incremental_bundle, fetch_remote_ref,
    freeze_cow_directory, freeze_cow_directory_with_excludes, has_ext4_superblock,
    host_working_tree_is_dirty, is_commit_ancestor, normalize_frozen_git_for_guest,
    publish_patch_to_host_branch, publish_patch_to_host_working_tree, resolve_commit,
    resolve_explicit_bare_git_dir, supports_file_reflink,
};
pub use patch::{
    PatchSummary, is_path_hidden, validate_patch, validate_repo_relative_path,
    validate_symlink_target,
};
pub use registry::{
    BaseDiskMeta, REGISTRY_SCHEMA_VERSION, StepRecord, WorktreeMode, WorktreeRecord,
    WorktreeRegistry, WorktreeState, validate_worktree_name,
};

/// Errors produced by `mabox-workspace`.
#[derive(Debug)]
pub enum WorkspaceError {
    Io(io::Error),
    NotGitRepo(PathBuf),
    Config(String),
    Registry(String),
    InvalidInput(String),
    InvalidState(String),
    NotFound(String),
    AlreadyExists(String),
    UnpublishedChanges(String),
    BranchExists(String),
    Conflict(String),
    VerifyFailed(String),
    UnsafePatch(String),
    Git(String),
    ControlPlane(String),
    Daemon(String),
    ExecFailed(String),
}

impl fmt::Display for WorkspaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::NotGitRepo(path) => {
                write!(f, "not inside a Git repository: {}", path.display())
            }
            Self::Config(msg) => write!(f, "workspace config error: {msg}"),
            Self::Registry(msg) => write!(f, "workspace registry error: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::InvalidState(msg) => write!(f, "invalid worktree state: {msg}"),
            Self::NotFound(name) => write!(f, "worktree not found: {name}"),
            Self::AlreadyExists(msg) | Self::UnpublishedChanges(msg) | Self::BranchExists(msg) => {
                write!(f, "{msg}")
            }
            Self::Conflict(msg) => write!(f, "merge/apply conflict: {msg}"),
            Self::VerifyFailed(msg) => write!(f, "verification failed: {msg}"),
            Self::UnsafePatch(msg) => write!(f, "unsafe patch rejected: {msg}"),
            Self::Git(msg) => write!(f, "git error: {msg}"),
            Self::ControlPlane(msg) => write!(f, "control-plane error: {msg}"),
            Self::Daemon(msg) => write!(f, "local dev daemon error: {msg}"),
            Self::ExecFailed(msg) => write!(f, "exec failed: {msg}"),
        }
    }
}

impl std::error::Error for WorkspaceError {}

impl From<io::Error> for WorkspaceError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
