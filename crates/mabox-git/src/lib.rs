//! `mabox-git`: RFC-0003 Phase 1 AI-First Executable Forge & GitHub Shadow Companion.
//!
//! Strictly non-invasive upper-layer platform communicating with `mabox`
//! exclusively over its public HTTP / Edge / ACP APIs (zero core crate intrusion).

#![forbid(unsafe_code)]

pub mod baker;
pub mod config;
pub mod distill;
pub mod domain;
pub mod github;
pub mod mabox_api;
pub mod runner;
pub mod server;
pub mod store;
pub mod trajectory;

pub use baker::{BakeResult, BakerError, bake_main_golden_snapshot, runtime_policy_from_config};
pub use config::{
    ConfigError, DeployConfig, DeployMode, EnvConfig, IsolationFloor, MaboxGitConfig,
    ResolvedRepoConfig, SecretSpec, SecurityConfig, ToolchainSource, TrajectoryConfig,
    parse_git_toml, resolve_repo_config_from_dir, resolve_repo_config_from_files,
};
pub use distill::{
    DistillError, DistillInput, DistillResolution, DistillTier, OutputManifest, OutputRuntime,
    PromoteRoute, PromoteRouteTarget, translate_authoritative_manifest, translate_workspace_dir,
    validate_output_manifest,
};
pub use domain::{
    Attempt, AttemptStatus, CapabilityLevel, ChangeBinding, ChangeRecord, ChangeStatus,
    ConflictState, DomainError, ExecutionAttestation, GitHubMirror, GitRefRecord, GitWalEntry,
    Grant, Intent, MirrorSyncMode, Principal, StagedEffect, TrajectoryRecord, deterministic_uuid,
    parse_repo_slug, sha256_hex,
};
pub use github::{
    CommitStatusPayload, GitHubApiClient, GitHubCommentReceipt, GitHubError, GitHubIssue,
    GitHubPullRequest, GitHubRepoInfo, GitHubWebhookEvent, HttpGitHubApiClient, PrEvidenceCard,
    compute_github_webhook_signature, parse_github_webhook, render_pr_evidence_comment,
    verify_github_webhook_signature,
};
pub use mabox_api::{
    AttestationPublicKey, CheckpointResponse, CreateSandboxRequest, CreateTemplateRequest,
    ExecCommandRequest, ExecCommandResponse, HttpMaboxPublicApiClient, MaboxApiError,
    MaboxPublicApiClient, PromoteMode, PromoteSandboxRequest, PromoteSandboxResponse,
    SandboxResponse, SandboxRuntimePolicy, ServiceResponse, TemplateBuildStep, TemplateResponse,
    UpsertServiceRequest,
};
pub use runner::{
    AttachTarget, ChangeDetail, CompanionError, DeployChangeRequest, DeployChangeResponse,
    ForgeCompanion, RegisterMirrorRequest, RegisterMirrorResponse, RunIssueRequest,
    RunIssueResponse, TrajectoryDetail, WebhookOutcome,
};
pub use store::{POSTGRES_SCHEMA_SQL, SqliteForgeStore, StoreError};
pub use trajectory::{
    AgentTracePointer, CasBlobStore, EntireSessionPointer, ExecutableTrajectory, HumanFeedback,
    InMemoryCasStore, LocalDirCasStore, MaboxGitNotePayload, ToolIoEvent, TrajectoryAttemptNode,
    TrajectoryEnv, TrajectoryError, TrajectoryTurn, redact_secrets,
};
