//! Multi-Harness Parallel Issue Runner, PR Scale-to-Zero Previewer,
//! Distill/Promote Deployer, and GitHub Shadow Companion Orchestrator
//! (RFC-0003 Phase 1 & RFC-0004 §7).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::baker::{
    BakeResult, BakerError, REPO_CONFIG_CANDIDATE_FILES, bake_main_golden_snapshot_from_sources,
    runtime_policy_from_config,
};
use crate::config::{DeployMode, ResolvedRepoConfig, resolve_repo_config_from_files};
use crate::dataset_export::{
    DatasetExportError, DatasetExportRequest, DatasetExportResponse, export_datasets,
};
use crate::distill::{
    DistillError, DistillInput, DistillResolution, DistillTier, OUTPUT_MANIFEST_PATH,
    translate_authoritative_manifest,
};
use crate::domain::{
    Attempt, AttemptStatus, CapabilityLevel, ChangeBinding, ChangeRecord, ChangeReview,
    ChangeStatus, CommitGuardAction, CommitGuardPolicy, CommitGuardViolation, ConflictState,
    DecisionRecord, DecisionStatus, DomainError, ExecutionAttestation, GitHubMirror, GitWalEntry,
    Grant, Intent, IntentClaim, MirrorSyncMode, Principal, ReviewDecision, StagedEffect,
    TrajectoryRecord, VerificationVerdict, decode_hex_bytes, deterministic_uuid,
    evaluate_commit_guard, parse_repo_slug, verify_signed_attestation_ed25519,
};
use crate::git_gateway::{
    AdvertisedRef, GitGateway, GitGatewayError, GitObject, GitService, ReceivePackOutcome,
    SmartHttpResponse, ZERO_OID, build_commit_object, build_packfile_v2,
    build_packfile_v2_from_entries, build_tree_hierarchy_from_files, encode_info_refs_response,
    extract_commit_parents, oid_to_hex, parse_oid_hex, three_way_merge_trees,
};
use crate::github::{
    CommitStatusPayload, GitHubApiClient, GitHubError, GitHubPullRequest, GitHubWebhookEvent,
    PrEvidenceCard, parse_github_webhook, render_pr_evidence_comment,
    verify_github_webhook_signature,
};
use crate::live_ref::{
    LiveRefError, LiveSynthesisLimits, SynthesizedLiveRef, synthesize_live_ref,
    validate_live_rel_path,
};
use crate::mabox_api::{
    CreateSandboxRequest, DormantEntryKind, ExecCommandRequest, MaboxApiError,
    MaboxPublicApiClient, PromoteMode, PromoteSandboxRequest, PromoteSandboxResponse,
    UpsertServiceRequest,
};
use crate::merge_queue::{
    CasCommitIntent, ForgeChangeNode, ForgeMergeQueueFsm, MergeQueueError, SpeculationPhase,
    SpeculativeForkPlan, VerificationFreshness,
};
use crate::pack_store::{DEFAULT_HOT_CACHE_MAX_BYTES, HotCacheStats, PackStore, PackTtlCohort};
use crate::store::{RepoPolicy, SqliteForgeStore, StoreError};
use crate::trajectory::{
    AgentTracePointer, CasBlobStore, EntireSessionPointer, ExecutableTrajectory, HumanFeedback,
    MaboxGitNotePayload, ToolIoEvent, TrajectoryAttemptNode, TrajectoryEnv, TrajectoryError,
    TrajectoryTurn, redact_secrets,
};

const DEFAULT_GRANT_TTL_MS: u64 = 3_600_000; // 1 hour (ZSP)
const MAX_GRANT_TTL_MS: u64 = 86_400_000; // 24 hours hard ZSP ceiling
const DEFAULT_INTENT_CLAIM_TTL_MS: u64 = 600_000; // 10 minutes lease
const DEFAULT_PREVIEW_PORT: u16 = 3000;

/// Orchestrator error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompanionError {
    Domain(DomainError),
    Baker(BakerError),
    Distill(DistillError),
    GitHub(GitHubError),
    MaboxApi(MaboxApiError),
    Store(StoreError),
    Trajectory(TrajectoryError),
    GitGateway(GitGatewayError),
    LiveRef(LiveRefError),
    MergeQueue(MergeQueueError),
    DatasetExport(DatasetExportError),
    NotFound(String),
    BadRequest(String),
    Conflict(String),
    NeedsDecision(Box<DecisionRecord>),
}

impl CompanionError {
    /// Maps this error to an appropriate HTTP status code.
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::Domain(DomainError::GrantExpired | DomainError::GrantEscalation(_))
            | Self::GitGateway(GitGatewayError::ReadOnlyRef(_))
            | Self::Trajectory(TrajectoryError::TrainingOptOut(_))
            | Self::DatasetExport(
                DatasetExportError::CrossTenantViolation { .. }
                | DatasetExportError::SecretLeakDetected { .. },
            ) => 403,
            Self::Domain(_)
            | Self::BadRequest(_)
            | Self::Distill(_)
            | Self::LiveRef(_)
            | Self::DatasetExport(DatasetExportError::InvalidRequest(_))
            | Self::GitGateway(
                GitGatewayError::InvalidService(_)
                | GitGatewayError::InvalidPktLine(_)
                | GitGatewayError::InvalidOid(_)
                | GitGatewayError::InvalidRefName(_)
                | GitGatewayError::InvalidPack(_)
                | GitGatewayError::MissingObject(_),
            ) => 400,
            Self::MergeQueue(
                MergeQueueError::ChangeNotFound(_)
                | MergeQueueError::ParentNotFound(_)
                | MergeQueueError::SpeculationNotFound(_),
            )
            | Self::NotFound(_) => 404,
            Self::MergeQueue(_) | Self::Conflict(_) | Self::NeedsDecision(_) => 409,
            Self::GitHub(e) => match e.status {
                Some(code) => code,
                None => 502,
            },
            Self::MaboxApi(e) => match e.status {
                Some(code) => code,
                None => 502,
            },
            Self::Baker(_)
            | Self::Store(_)
            | Self::Trajectory(_)
            | Self::GitGateway(GitGatewayError::PackStore(_) | GitGatewayError::Store(_))
            | Self::DatasetExport(
                DatasetExportError::Store(_) | DatasetExportError::Trajectory(_),
            ) => 500,
        }
    }
}

impl fmt::Display for CompanionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(e) => write!(f, "{e}"),
            Self::Baker(e) => write!(f, "{e}"),
            Self::Distill(e) => write!(f, "{e}"),
            Self::GitHub(e) => write!(f, "{e}"),
            Self::MaboxApi(e) => write!(f, "{e}"),
            Self::Store(e) => write!(f, "{e}"),
            Self::Trajectory(e) => write!(f, "{e}"),
            Self::GitGateway(e) => write!(f, "{e}"),
            Self::LiveRef(e) => write!(f, "{e}"),
            Self::MergeQueue(e) => write!(f, "{e}"),
            Self::DatasetExport(e) => write!(f, "{e}"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::BadRequest(msg) => write!(f, "bad request: {msg}"),
            Self::Conflict(msg) => write!(f, "conflict: {msg}"),
            Self::NeedsDecision(dec) => write!(
                f,
                "commit guard / NeedsDecision {} blocked action: {}",
                dec.decision_id, dec.reason
            ),
        }
    }
}

impl std::error::Error for CompanionError {}

/// Request to register a GitHub shadow mirror (`POST /v1/mirrors`) or standalone
/// cloud-native `Space` (`POST /v1/spaces` or `local_only: true`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegisterMirrorRequest {
    pub repo: String,
    #[serde(default)]
    pub sync_mode: MirrorSyncMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
    #[serde(default = "default_true")]
    pub bake_now: bool,
    /// When `true`, registers a standalone cloud-native `Space` backed exclusively
    /// by `mabox-git-server`'s `PackStore` with zero outbound GitHub API calls.
    #[serde(default)]
    pub local_only: bool,
}

const fn default_true() -> bool {
    true
}

/// Response from registering a mirror.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegisterMirrorResponse {
    pub mirror: GitHubMirror,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_bake: Option<BakeResult>,
}

/// Request to fan out a multi-harness Issue run (`POST /v1/issues/{id}/run`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RunIssueRequest {
    pub repo_id: String,
    pub issue_id: String,
    pub harnesses: Vec<String>,
    #[serde(default = "default_true")]
    pub verify: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Optional explicit shell command executed in each attempt sandbox instead of
    /// resolving a harness command from `HarnessCatalog`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solve_cmd: Option<String>,
    /// Optional verifier shell command override (defaults to `.mabox/git.toml` `verify`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_cmd: Option<String>,
}

/// Outcome of a multi-harness Issue run.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RunIssueResponse {
    pub intent: Intent,
    pub base_template_id: String,
    pub attempts: Vec<Attempt>,
    pub selected_attempt_id: Option<String>,
    pub change: ChangeRecord,
    pub binding: ChangeBinding,
    pub trajectory: TrajectoryRecord,
    pub git_note: MaboxGitNotePayload,
}

/// Request to deploy/promote a verified change (`POST /v1/changes/{id}/deploy`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeployChangeRequest {
    #[serde(default)]
    pub prod: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary_pct: Option<u8>,
    #[serde(default)]
    pub mode: DeployMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distill_input: Option<DistillInput>,
}

/// Result of deploying/promoting a change via `POST /v1/sandboxes/{id}/promote`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeployChangeResponse {
    pub change_id: String,
    pub promotion: PromoteSandboxResponse,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distill: Option<DistillResolution>,
}

/// Metadata required for `mabox git attach <mr>` to bridge directly into `mabox acp`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AttachTarget {
    pub change_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    pub sandbox_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<String>,
    pub mabox_endpoint: String,
    pub stdio_ws_url: String,
    pub guest_cwd: String,
}

/// Structured webhook processing summary.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WebhookOutcome {
    pub handled: bool,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bake: Option<BakeResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub updated_changes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_comment_url: Option<String>,
}

/// Enriched GitHub mirror view returned by `GET /v1/mirrors` and bake responses.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MirrorView {
    #[serde(flatten)]
    pub mirror: GitHubMirror,
    pub github_repo: String,
    pub main_template_id: Option<String>,
    pub last_main_commit: Option<String>,
    pub updated_at_unix_ms: u64,
}

impl MirrorView {
    /// Projects a [`GitHubMirror`] into an API-ready [`MirrorView`].
    #[must_use]
    pub fn from_mirror(mirror: GitHubMirror) -> Self {
        let github_repo = format!("github.com/{}/{}", mirror.owner, mirror.repo);
        let main_template_id = mirror.current_main_template_id.clone();
        let last_main_commit = mirror.current_main_sha.clone();
        let updated_at_unix_ms = mirror.last_synced_at_ms;
        Self {
            mirror,
            github_repo,
            main_template_id,
            last_main_commit,
            updated_at_unix_ms,
        }
    }
}

/// Optional request body for `POST /v1/mirrors/{owner}/{repo}/bake`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct BakeMirrorRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
}

/// Response payload for `POST /v1/mirrors/{owner}/{repo}/bake`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BakeMirrorResponse {
    pub mirror: MirrorView,
    pub bake: BakeResult,
}

/// Summary row returned by `GET /v1/changes`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChangeListItem {
    #[serde(flatten)]
    pub change: ChangeRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<ChangeBinding>,
    #[serde(default)]
    pub bindings: Vec<ChangeBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<ExecutionAttestation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_ref: Option<String>,
    #[serde(default)]
    pub attempts: Vec<Attempt>,
}

/// Summary row returned by `GET /v1/trajectories`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrajectorySummary {
    #[serde(flatten)]
    pub record: TrajectoryRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_id: Option<String>,
    pub attempts_count: usize,
    pub passed_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_harness: Option<String>,
    pub has_human_feedback: bool,
}

/// One speculative `CoW` chain (`main+MR1`, `main+MR1+MR2`, ...) in the merge queue.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SpeculativeChainView {
    pub speculation_id: u64,
    pub label: String,
    pub base_main_oid: String,
    pub base_main_version: u64,
    pub base_template_id: String,
    pub included_changes: Vec<String>,
    pub phase: SpeculationPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_merged_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

/// Per-repository snapshot of the Speculative `CoW` Merge Queue (`GET /v1/merge-queue`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RepoMergeQueueView {
    pub repo_id: String,
    pub default_branch: String,
    pub main_head_oid: String,
    pub main_ref_version: u64,
    pub golden_template_id: String,
    pub max_speculative_depth: usize,
    pub queued_changes: Vec<ForgeChangeNode>,
    pub speculative_chains: Vec<SpeculativeChainView>,
    pub evicted_changes: Vec<String>,
}

/// Top-level response for `GET /v1/merge-queue`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MergeQueueSnapshot {
    pub queues: Vec<RepoMergeQueueView>,
}

/// Single Git ref entry returned by `GET /v1/repos/{owner}/{repo}/refs`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RepoRefView {
    pub ref_name: String,
    pub oid: String,
    pub version: u64,
    pub category: String,
    pub is_virtual: bool,
}

/// Response for `GET /v1/repos/{owner}/{repo}/refs`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RepoRefsResponse {
    pub repo_id: String,
    pub refs: Vec<RepoRefView>,
}

/// Response for `GET /v1/repos/{owner}/{repo}/wal`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RepoWalResponse {
    pub repo_id: String,
    pub wal: Vec<GitWalEntry>,
    pub pack_cache: HotCacheStats,
}

/// Full trajectory inspection response (`GET /v1/trajectories/{id}`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrajectoryDetail {
    pub record: TrajectoryRecord,
    pub trajectory: ExecutableTrajectory,
    pub git_note: MaboxGitNotePayload,
}

/// Detailed change inspection response (`GET /v1/changes/{id}`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChangeDetail {
    pub change: ChangeRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<ChangeBinding>,
    #[serde(default)]
    pub bindings: Vec<ChangeBinding>,
    #[serde(default)]
    pub attempts: Vec<Attempt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<ExecutionAttestation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_diff: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trajectory: Option<TrajectoryRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_note: Option<MaboxGitNotePayload>,
    #[serde(default)]
    pub verifications: Vec<VerificationVerdict>,
    #[serde(default)]
    pub reviews: Vec<ChangeReview>,
    #[serde(default)]
    pub decisions: Vec<DecisionRecord>,
}

/// Request to create a first-class [`Intent`] (`POST /v1/intents`, GitHub-free).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CreateIntentRequest {
    pub repo_id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    #[serde(default)]
    pub verifiers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repro_checkpoint_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_max_attempts: Option<u32>,
}

/// Enriched Intent summary returned by `GET /v1/intents`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IntentView {
    #[serde(flatten)]
    pub intent: Intent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_claim: Option<IntentClaim>,
    pub attempt_count: usize,
}

/// Detailed Intent inspection returned by `GET /v1/intents/{id}`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IntentDetail {
    pub intent: Intent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_claim: Option<IntentClaim>,
    #[serde(default)]
    pub sub_intents: Vec<Intent>,
    #[serde(default)]
    pub attempts: Vec<Attempt>,
    #[serde(default)]
    pub decisions: Vec<DecisionRecord>,
}

/// Request to claim an [`Intent`] with a bounded lease (`POST /v1/intents/{id}/claim`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClaimIntentRequest {
    pub claimant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
}

/// Request to delegate a child sub-intent carrying an attenuated child [`Grant`]
/// (`POST /v1/intents/{id}/sub-intents`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CreateSubIntentRequest {
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub verifiers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repro_checkpoint_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_max_attempts: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_grant_id: Option<String>,
    pub child_principal: Principal,
    pub child_ceiling: CapabilityLevel,
    pub child_capabilities: BTreeMap<String, CapabilityLevel>,
    pub child_ttl_ms: u64,
}

/// Response from `POST /v1/intents/{id}/sub-intents`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CreateSubIntentResponse {
    pub sub_intent: Intent,
    pub child_grant: GrantView,
}

/// Request to issue a root Human [`Grant`] (`POST /v1/grants`, ZSP).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IssueGrantRequest {
    pub principal: Principal,
    pub ceiling: CapabilityLevel,
    pub capabilities: BTreeMap<String, CapabilityLevel>,
    pub ttl_ms: u64,
}

/// Request to attenuate an existing [`Grant`] (`POST /v1/grants/{id}/attenuate`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AttenuateGrantRequest {
    pub principal: Principal,
    pub ceiling: CapabilityLevel,
    pub capabilities: BTreeMap<String, CapabilityLevel>,
    pub ttl_ms: u64,
}

/// Live view of a [`Grant`] including remaining TTL & effective capabilities.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GrantView {
    #[serde(flatten)]
    pub grant: Grant,
    pub active: bool,
    pub expires_at_ms: u64,
    pub remaining_ttl_ms: u64,
    pub effective_capabilities: BTreeMap<String, CapabilityLevel>,
}

impl GrantView {
    /// Projects a [`Grant`] into an API view evaluated at `now_ms`.
    #[must_use]
    pub fn at(grant: Grant, now_ms: u64) -> Self {
        let active = grant.is_active_at(now_ms);
        let expires_at_ms = grant.expires_at_ms();
        let remaining_ttl_ms = grant.remaining_ttl_ms(now_ms);
        let effective_capabilities = grant.effective_capabilities(now_ms);
        Self {
            grant,
            active,
            expires_at_ms,
            remaining_ttl_ms,
            effective_capabilities,
        }
    }
}

/// Request to run an independent cross-verification (`POST /v1/changes/{id}/verify`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct VerifyChangeRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_git_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
}

/// Request to record a review / feedback / approval / rejection (`POST /v1/changes/{id}/review`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReviewChangeRequest {
    #[serde(default = "default_reviewer")]
    pub reviewer: String,
    #[serde(default = "default_review_decision")]
    pub decision: ReviewDecision,
    #[serde(default)]
    pub comment: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub takeover_acp_diff: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
}

fn default_reviewer() -> String {
    "human".to_owned()
}

const fn default_review_decision() -> ReviewDecision {
    ReviewDecision::Comment
}

/// Request to escalate an explicit `NeedsDecision` gate (`POST /v1/decisions`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CreateDecisionRequest {
    pub repo_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_id: Option<String>,
    pub reason: String,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repro_checkpoint_id: Option<String>,
}

/// Request to resolve a `NeedsDecision` gate (`POST /v1/decisions/{id}/resolve`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResolveDecisionRequest {
    pub selected_option: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
}

/// Request to configure a repository's tenant ownership & fail-closed post-training
/// opt-in policy (`PUT /v1/repos/{owner}/{repo}/policy`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SetRepoPolicyRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub export_for_training: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
}

/// Request to toggle explicit trajectory training opt-in (`POST /v1/trajectories/{id}/opt-in`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SetTrajectoryOptInRequest {
    pub training_opt_in: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
}

/// Request to configure a repository's declarative `CommitGuard` policy
/// (`PUT /v1/repos/{owner}/{repo}/commit-guard`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct SetCommitGuardRequest {
    #[serde(default)]
    pub require_verified_attestation: bool,
    #[serde(default)]
    pub require_cross_verify: bool,
    #[serde(default)]
    pub require_human_approval: bool,
    #[serde(default)]
    pub protected_paths: Vec<String>,
    #[serde(default)]
    pub require_prod_deploy_quorum: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
}

/// Request payload for `POST /v1/changes/{id}/merge` (Speculative `CoW` Merge Queue).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct MergeChangeRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_cmd: Option<String>,
}

/// Outcome of driving a change through the Speculative `CoW` Merge Queue.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MergeChangeResponse {
    pub change_id: String,
    pub repo_id: String,
    pub status: ChangeStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_commit_sha: Option<String>,
    pub main_ref_version: u64,
    pub speculation_id: u64,
    pub cas_retries: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evicted_changes: Vec<String>,
}

/// Core non-invasive RFC-0003 Phase 1–3 Forge orchestrator.
pub struct ForgeCompanion {
    store: Arc<SqliteForgeStore>,
    mabox: Arc<dyn MaboxPublicApiClient>,
    github: Arc<dyn GitHubApiClient>,
    cas: Arc<dyn CasBlobStore>,
    pack_store: Arc<PackStore>,
    merge_queues: Mutex<BTreeMap<String, ForgeMergeQueueFsm>>,
    live_limits: LiveSynthesisLimits,
    default_tenant: String,
    edge_base_domain: String,
    public_git_base_url: Option<String>,
    webhook_secret: Option<String>,
    require_grants: bool,
}

impl ForgeCompanion {
    /// Creates a new [`ForgeCompanion`] backed by independent persistence, CAS,
    /// `mabox` public HTTP client, and GitHub client.
    #[must_use]
    pub fn new(
        store: Arc<SqliteForgeStore>,
        mabox: Arc<dyn MaboxPublicApiClient>,
        github: Arc<dyn GitHubApiClient>,
        cas: Arc<dyn CasBlobStore>,
        edge_base_domain: impl Into<String>,
        webhook_secret: Option<String>,
    ) -> Self {
        Self {
            store,
            mabox,
            github,
            cas,
            pack_store: Arc::new(PackStore::in_memory(DEFAULT_HOT_CACHE_MAX_BYTES)),
            merge_queues: Mutex::new(BTreeMap::new()),
            live_limits: LiveSynthesisLimits::default(),
            default_tenant: "default".to_owned(),
            edge_base_domain: edge_base_domain.into(),
            public_git_base_url: None,
            webhook_secret: webhook_secret.filter(|s| !s.trim().is_empty()),
            require_grants: false,
        }
    }

    /// Requires a valid scoped [`Grant`] (`X-Mabox-Grant`) on all mutating agent endpoints.
    #[must_use]
    pub const fn with_require_grants(mut self, require: bool) -> Self {
        self.require_grants = require;
        self
    }

    /// Configures the self-hosted Smart HTTP base URL (e.g. `http://127.0.0.1:8090`)
    /// used by the Golden Snapshot Baker when cloning `PackStore`-hosted Spaces.
    #[must_use]
    pub fn with_public_git_base_url(mut self, base_url: impl Into<String>) -> Self {
        let trimmed = base_url.into().trim().trim_end_matches('/').to_owned();
        if !trimmed.is_empty() {
            self.public_git_base_url = Some(trimmed);
        }
        self
    }

    /// Configures a custom [`PackStore`] (e.g. disk CHBL cache + S3/local CAS).
    #[must_use]
    pub fn with_pack_store(mut self, pack_store: Arc<PackStore>) -> Self {
        self.pack_store = pack_store;
        self
    }

    /// Configures the default tenant namespace for newly recorded trajectories.
    #[must_use]
    pub fn with_tenant(mut self, tenant: impl Into<String>) -> Self {
        let t = tenant.into();
        if !t.trim().is_empty() {
            self.default_tenant = t;
        }
        self
    }

    /// Configures fail-closed size/entry limits for virtual `refs/live/*` synthesis.
    #[must_use]
    pub const fn with_live_limits(mut self, limits: LiveSynthesisLimits) -> Self {
        self.live_limits = limits;
        self
    }

    /// Returns a shared reference to the underlying [`PackStore`].
    #[must_use]
    pub fn pack_store(&self) -> &Arc<PackStore> {
        &self.pack_store
    }

    /// Returns a shared reference to the underlying [`SqliteForgeStore`].
    #[must_use]
    pub fn store(&self) -> &Arc<SqliteForgeStore> {
        &self.store
    }

    /// Returns the default tenant namespace.
    #[must_use]
    pub fn default_tenant(&self) -> &str {
        &self.default_tenant
    }

    #[must_use]
    pub fn mabox_endpoint(&self) -> &str {
        self.mabox.endpoint()
    }

    /// Lists all registered GitHub mirrors.
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError::Store`] on database failure.
    pub fn list_mirrors(&self) -> Result<Vec<GitHubMirror>, CompanionError> {
        self.store.list_mirrors().map_err(CompanionError::Store)
    }

    /// Lists all registered GitHub mirrors projected with UI-friendly aliases.
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError::Store`] on database failure.
    pub fn list_mirror_views(&self) -> Result<Vec<MirrorView>, CompanionError> {
        Ok(self
            .store
            .list_mirrors()
            .map_err(CompanionError::Store)?
            .into_iter()
            .map(MirrorView::from_mirror)
            .collect())
    }

    /// Triggers an incremental `main` Golden Snapshot bake for a registered mirror.
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError`] if the repo slug is invalid, the mirror is
    /// not registered, no target commit SHA can be resolved, or baking fails.
    pub async fn bake_mirror(
        &self,
        owner: &str,
        repo: &str,
        commit_sha: Option<&str>,
    ) -> Result<BakeMirrorResponse, CompanionError> {
        let (clean_owner, clean_repo) =
            parse_repo_slug(&format!("{owner}/{repo}")).map_err(CompanionError::Domain)?;
        let repo_id = format!("{clean_owner}/{clean_repo}");
        let mirror = self
            .store
            .get_mirror(&repo_id)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| {
                CompanionError::NotFound(format!("mirror {repo_id:?} not registered"))
            })?;

        let main_ref = format!("refs/heads/{}", mirror.default_branch);
        let local_main_oid = self
            .store
            .get_git_ref(&repo_id, &main_ref)
            .map_err(CompanionError::Store)?
            .map(|r| r.oid);
        let local_main_in_pack = if let Some(ref oid) = local_main_oid {
            GitGateway::read_commit_files(&self.store, &self.pack_store, &repo_id, oid, &[])
                .await
                .ok()
                .flatten()
                .is_some()
        } else {
            false
        };

        let target_sha = if let Some(sha) = commit_sha.map(str::trim).filter(|s| !s.is_empty()) {
            sha.to_owned()
        } else if local_main_in_pack && let Some(oid) = local_main_oid {
            oid
        } else if let Ok(info) = self
            .github
            .fetch_repo_info(&mirror.owner, &mirror.repo)
            .await
            && !info.head_sha.is_empty()
        {
            info.head_sha
        } else if let Some(sha) = mirror.current_main_sha.clone() {
            sha
        } else if let Some(oid) = local_main_oid {
            oid
        } else {
            return Err(CompanionError::BadRequest(format!(
                "unable to resolve target commit SHA for mirror {repo_id}"
            )));
        };

        let now_ms = current_unix_ms();
        let bake = bake_main_golden_snapshot_from_sources(
            &self.store,
            Some(&self.pack_store),
            self.mabox.as_ref(),
            self.github.as_ref(),
            &mirror,
            &target_sha,
            self.public_git_base_url.as_deref(),
            now_ms,
        )
        .await
        .map_err(CompanionError::Baker)?;

        let fresh_mirror = self
            .store
            .get_mirror(&repo_id)
            .map_err(CompanionError::Store)?
            .unwrap_or(mirror);

        Ok(BakeMirrorResponse {
            mirror: MirrorView::from_mirror(fresh_mirror),
            bake,
        })
    }

    /// Lists changes optionally filtered by `repo_id`.
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError::Store`] on database failure.
    pub fn list_changes(&self, repo_id: Option<&str>) -> Result<Vec<ChangeRecord>, CompanionError> {
        self.store
            .list_changes(repo_id)
            .map_err(CompanionError::Store)
    }

    /// Lists changes enriched with bindings, preview URL, attestation, and attempts.
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError::Store`] on database failure.
    pub fn list_change_views(
        &self,
        repo_id: Option<&str>,
    ) -> Result<Vec<ChangeListItem>, CompanionError> {
        let changes = self
            .store
            .list_changes(repo_id)
            .map_err(CompanionError::Store)?;
        let mut out = Vec::with_capacity(changes.len());
        for change in changes {
            let bindings = self
                .store
                .list_bindings_for_change(&change.change_id)
                .map_err(CompanionError::Store)?;
            let binding = bindings.first().cloned();
            let preview_url = binding.as_ref().and_then(|b| b.preview_url.clone());
            let attestation = binding.as_ref().and_then(|b| b.attestation.clone());
            let harness_ref = binding.as_ref().and_then(|b| b.harness_ref.clone());
            let attempts = match &change.intent_id {
                Some(intent_id) => self
                    .store
                    .list_attempts_for_intent(intent_id)
                    .map_err(CompanionError::Store)?,
                None => Vec::new(),
            };
            out.push(ChangeListItem {
                change,
                binding,
                bindings,
                preview_url,
                attestation,
                harness_ref,
                attempts,
            });
        }
        Ok(out)
    }

    /// Registers a GitHub repository shadow mirror and optionally bakes its
    /// initial `main` Golden Snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError`] on invalid repo slug, GitHub API failure,
    /// bake failure, or store failure.
    pub async fn register_mirror(
        &self,
        req: RegisterMirrorRequest,
    ) -> Result<RegisterMirrorResponse, CompanionError> {
        let (owner, repo) = parse_repo_slug(&req.repo).map_err(CompanionError::Domain)?;
        let repo_id = format!("{owner}/{repo}");
        let now_ms = current_unix_ms();

        let existing = self
            .store
            .get_mirror(&repo_id)
            .map_err(CompanionError::Store)?;
        let local_refs = self
            .store
            .list_git_refs(&repo_id)
            .map_err(CompanionError::Store)?;

        let (default_branch, head_sha) = if req.local_only || !local_refs.is_empty() {
            let branch = req
                .default_branch
                .filter(|b| !b.trim().is_empty())
                .or_else(|| {
                    if local_refs.iter().any(|r| r.ref_name == "refs/heads/main") {
                        Some("main".to_owned())
                    } else {
                        local_refs
                            .iter()
                            .find_map(|r| r.ref_name.strip_prefix("refs/heads/").map(str::to_owned))
                    }
                })
                .unwrap_or_else(|| "main".to_owned());
            let head_ref = format!("refs/heads/{branch}");
            let sha = local_refs
                .iter()
                .find(|r| r.ref_name == head_ref)
                .map(|r| r.oid.clone())
                .or_else(|| existing.as_ref().and_then(|m| m.current_main_sha.clone()))
                .unwrap_or_default();
            let _ = self
                .store
                .ensure_repo(&owner, &repo, &branch, now_ms)
                .map_err(CompanionError::Store)?;
            (branch, sha)
        } else {
            let info = self
                .github
                .fetch_repo_info(&owner, &repo)
                .await
                .map_err(CompanionError::GitHub)?;
            let branch = req.default_branch.unwrap_or(info.default_branch);
            (branch, info.head_sha)
        };

        let mirror = GitHubMirror {
            repo_id: repo_id.clone(),
            owner,
            repo,
            default_branch,
            sync_mode: req.sync_mode,
            current_main_sha: existing
                .as_ref()
                .and_then(|m| m.current_main_sha.clone())
                .or_else(|| (!head_sha.is_empty()).then(|| head_sha.clone())),
            current_main_template_id: existing
                .as_ref()
                .and_then(|m| m.current_main_template_id.clone()),
            last_synced_at_ms: now_ms,
            created_at_ms: existing.map_or(now_ms, |m| m.created_at_ms),
        };
        self.store
            .upsert_mirror(&mirror)
            .map_err(CompanionError::Store)?;

        let initial_bake = if req.bake_now && !head_sha.is_empty() {
            let bake = bake_main_golden_snapshot_from_sources(
                &self.store,
                Some(&self.pack_store),
                self.mabox.as_ref(),
                self.github.as_ref(),
                &mirror,
                &head_sha,
                self.public_git_base_url.as_deref(),
                now_ms,
            )
            .await
            .map_err(CompanionError::Baker)?;
            Some(bake)
        } else {
            None
        };

        let fresh_mirror = self
            .store
            .get_mirror(&repo_id)
            .map_err(CompanionError::Store)?
            .unwrap_or(mirror);

        Ok(RegisterMirrorResponse {
            mirror: fresh_mirror,
            initial_bake,
        })
    }

    /// Processes a GitHub webhook event (`push`, `pull_request`, `issue_comment`).
    ///
    /// # Errors
    ///
    /// Fails closed on invalid HMAC signature, unregistered mirror, or downstream API errors.
    #[allow(clippy::too_many_lines)]
    pub async fn handle_github_webhook(
        &self,
        event_name: &str,
        signature_header: Option<&str>,
        raw_body: &[u8],
    ) -> Result<WebhookOutcome, CompanionError> {
        if let Some(secret) = &self.webhook_secret {
            verify_github_webhook_signature(secret, raw_body, signature_header)
                .map_err(CompanionError::GitHub)?;
        }

        let event = parse_github_webhook(event_name, raw_body).map_err(CompanionError::GitHub)?;
        let now_ms = current_unix_ms();

        match event {
            GitHubWebhookEvent::Ignored { reason } => Ok(WebhookOutcome {
                handled: false,
                action: format!("ignored: {reason}"),
                bake: None,
                updated_changes: Vec::new(),
                evidence_comment_url: None,
            }),
            GitHubWebhookEvent::Push {
                repo_id,
                branch,
                after_sha,
                ..
            } => {
                let mirror = self
                    .store
                    .get_mirror(&repo_id)
                    .map_err(CompanionError::Store)?
                    .ok_or_else(|| {
                        CompanionError::NotFound(format!("mirror {repo_id:?} not registered"))
                    })?;
                if branch != mirror.default_branch {
                    return Ok(WebhookOutcome {
                        handled: false,
                        action: format!(
                            "ignored push to non-default branch {branch:?} (default={:?})",
                            mirror.default_branch
                        ),
                        bake: None,
                        updated_changes: Vec::new(),
                        evidence_comment_url: None,
                    });
                }

                // 1. Incrementally bake a fresh `main` Golden Snapshot using `base_template_id`.
                let bake = bake_main_golden_snapshot_from_sources(
                    &self.store,
                    Some(&self.pack_store),
                    self.mabox.as_ref(),
                    self.github.as_ref(),
                    &mirror,
                    &after_sha,
                    self.public_git_base_url.as_deref(),
                    now_ms,
                )
                .await
                .map_err(CompanionError::Baker)?;

                let refreshed_mirror = self
                    .store
                    .get_mirror(&repo_id)
                    .map_err(CompanionError::Store)?
                    .unwrap_or(mirror);

                // 2. Refresh open PRs against the new `main` Golden Snapshot,
                //    updating their Scale-to-Zero preview URL + signed attestation comment.
                let open_prs = self
                    .github
                    .list_open_pull_requests(&refreshed_mirror.owner, &refreshed_mirror.repo)
                    .await
                    .map_err(CompanionError::GitHub)?;

                let mut updated_changes = Vec::new();
                let mut last_comment_url = None;
                for pr in open_prs {
                    let (change, comment_url) = self
                        .verify_and_preview_pr(
                            &refreshed_mirror,
                            &pr,
                            Some(&bake.resolved_config),
                            now_ms,
                        )
                        .await?;
                    updated_changes.push(change.change_id);
                    if comment_url.is_some() {
                        last_comment_url = comment_url;
                    }
                }

                Ok(WebhookOutcome {
                    handled: true,
                    action: "main_golden_snapshot_baked".to_owned(),
                    bake: Some(bake),
                    updated_changes,
                    evidence_comment_url: last_comment_url,
                })
            }
            GitHubWebhookEvent::PullRequest {
                repo_id,
                pr_number,
                title,
                head_sha,
                base_sha,
                head_ref,
                base_ref,
                ..
            } => {
                let mirror = self
                    .store
                    .get_mirror(&repo_id)
                    .map_err(CompanionError::Store)?
                    .ok_or_else(|| {
                        CompanionError::NotFound(format!("mirror {repo_id:?} not registered"))
                    })?;
                let pr = GitHubPullRequest {
                    number: pr_number,
                    title,
                    head_sha,
                    base_sha,
                    head_ref,
                    base_ref,
                };
                let (change, comment_url) = self
                    .verify_and_preview_pr(&mirror, &pr, None, now_ms)
                    .await?;
                Ok(WebhookOutcome {
                    handled: true,
                    action: format!("pr_{pr_number}_verified_and_previewed"),
                    bake: None,
                    updated_changes: vec![change.change_id],
                    evidence_comment_url: comment_url,
                })
            }
            GitHubWebhookEvent::IssueCommentRun {
                repo_id,
                issue_number,
                commenter,
                harnesses,
                verify,
            } => {
                let run_resp = self
                    .run_issue_multi_harness(RunIssueRequest {
                        repo_id,
                        issue_id: format!("issue/{issue_number}"),
                        harnesses,
                        verify,
                        prompt: None,
                        pr_number: None,
                        owner: Some(commenter),
                        solve_cmd: None,
                        verify_cmd: None,
                    })
                    .await?;
                Ok(WebhookOutcome {
                    handled: true,
                    action: format!("issue_{issue_number}_multi_harness_run"),
                    bake: None,
                    updated_changes: vec![run_resp.change.change_id],
                    evidence_comment_url: None,
                })
            }
        }
    }

    async fn resolve_mirror_config(
        &self,
        mirror: &GitHubMirror,
        git_ref: &str,
    ) -> Result<ResolvedRepoConfig, CompanionError> {
        let candidate_paths: Vec<String> = REPO_CONFIG_CANDIDATE_FILES
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let files = if let Some(pack_files) = GitGateway::read_commit_files(
            &self.store,
            &self.pack_store,
            &mirror.repo_id,
            git_ref,
            &candidate_paths,
        )
        .await
        .map_err(CompanionError::GitGateway)?
        {
            pack_files
        } else {
            self.github
                .fetch_repo_files(&mirror.owner, &mirror.repo, git_ref, &candidate_paths)
                .await
                .map_err(CompanionError::GitHub)?
        };
        resolve_repo_config_from_files(&files)
            .map_err(|e| CompanionError::Baker(BakerError::Config(e)))
    }

    #[allow(clippy::too_many_lines)]
    async fn verify_and_preview_pr(
        &self,
        mirror: &GitHubMirror,
        pr: &GitHubPullRequest,
        cached_config: Option<&ResolvedRepoConfig>,
        now_ms: u64,
    ) -> Result<(ChangeRecord, Option<String>), CompanionError> {
        let base_template_id = mirror.current_main_template_id.clone().ok_or_else(|| {
            CompanionError::BadRequest(format!(
                "mirror {} has no baked main Golden Snapshot yet",
                mirror.repo_id
            ))
        })?;
        let resolved = match cached_config {
            Some(c) => c.clone(),
            None => self.resolve_mirror_config(mirror, &pr.head_sha).await?,
        };
        let runtime_policy = runtime_policy_from_config(&resolved);

        let change_id = match self
            .store
            .find_change_by_pr(Some(&mirror.repo_id), pr.number)
            .map_err(CompanionError::Store)?
        {
            Some(existing) => existing.change_id,
            None => deterministic_uuid(
                "mabox-git-change",
                &format!("{}:pr:{}", mirror.repo_id, pr.number),
            ),
        };

        let short_sha = &pr.head_sha[..pr.head_sha.len().min(10)];
        let sandbox_id = format!("sb-pr-{}-{short_sha}", pr.number);
        let mut labels = BTreeMap::new();
        labels.insert("mabox.git/repo".to_owned(), mirror.repo_id.clone());
        labels.insert("mabox.git/change".to_owned(), change_id.clone());
        labels.insert("mabox.git/pr".to_owned(), pr.number.to_string());

        let _sb = self
            .mabox
            .create_sandbox(CreateSandboxRequest {
                sandbox_id: sandbox_id.clone(),
                template_id: base_template_id.clone(),
                harness: None,
                policy: runtime_policy.clone(),
                labels,
            })
            .await
            .map_err(CompanionError::MaboxApi)?;

        let verify_cmd = resolved.verify.clone().unwrap_or_else(|| "true".to_owned());
        let exec_res = self
            .mabox
            .exec_command(ExecCommandRequest {
                sandbox_id: sandbox_id.clone(),
                command: vec!["sh".to_owned(), "-lc".to_owned(), verify_cmd.clone()],
                cwd: Some("/workspace".to_owned()),
                timeout_ms: Some(120_000),
            })
            .await
            .map_err(CompanionError::MaboxApi)?;

        let verified = exec_res.exit_code == 0;
        let checkpoint = if verified {
            Some(
                self.mabox
                    .checkpoint_sandbox(&sandbox_id, &format!("pr-{}-verified", pr.number))
                    .await
                    .map_err(CompanionError::MaboxApi)?,
            )
        } else {
            None
        };

        let service_id = format!("pr-{}-{}", pr.number, sanitize_dns(&mirror.repo));
        let revision_id = format!("rev-{short_sha}");
        let domain = format!("{service_id}.{}", self.edge_base_domain);
        let preview_service = self
            .mabox
            .upsert_service(UpsertServiceRequest {
                service_id: service_id.clone(),
                revision_id: revision_id.clone(),
                template_id: base_template_id.clone(),
                checkpoint_id: checkpoint.as_ref().map(|c| c.checkpoint_id.clone()),
                domain,
                port: resolved.config.deploy.port.unwrap_or(DEFAULT_PREVIEW_PORT),
                min_isolation: resolved.config.security.min_isolation,
                min_replicas: 0,
                max_replicas: 4,
                scale_to_zero_mode: "pause".to_owned(),
                policy: runtime_policy,
            })
            .await
            .map_err(CompanionError::MaboxApi)?;

        let staged_effect = StagedEffect::GitPatch {
            repo_id: mirror.repo_id.clone(),
            base_commit_sha: pr.base_sha.clone(),
            head_commit_sha: pr.head_sha.clone(),
            patch_cas_ref: None,
            files_changed: Vec::new(),
        };

        let mut change = ChangeRecord {
            change_id: change_id.clone(),
            repo_id: mirror.repo_id.clone(),
            parent_change_id: None,
            intent_id: None,
            pr_number: Some(pr.number),
            head_commit_sha: pr.head_sha.clone(),
            base_commit_sha: pr.base_sha.clone(),
            conflict_state: ConflictState::Clean,
            status: ChangeStatus::Verifying,
            staged_effects: vec![staged_effect],
            updated_at_ms: now_ms,
        };
        if verified {
            change
                .transition(ChangeStatus::Ready, now_ms)
                .map_err(CompanionError::Domain)?;
        } else {
            change
                .transition(ChangeStatus::Draft, now_ms)
                .map_err(CompanionError::Domain)?;
        }
        self.store
            .upsert_change(&change)
            .map_err(CompanionError::Store)?;

        let binding = ChangeBinding {
            change_id: change_id.clone(),
            commit_sha: pr.head_sha.clone(),
            base_template_id: base_template_id.clone(),
            sandbox_id: Some(sandbox_id.clone()),
            harness_ref: None,
            verified_checkpoint_id: checkpoint.as_ref().map(|c| c.checkpoint_id.clone()),
            preview_service_id: Some(preview_service.service_id.clone()),
            preview_revision_id: Some(preview_service.revision_id.clone()),
            preview_url: Some(preview_service.url.clone()),
            attestation_sig: exec_res
                .attestation
                .as_ref()
                .map(|a| a.signature_hex.clone()),
            attestation: exec_res.attestation.clone(),
            updated_at_ms: now_ms,
        };
        self.store
            .upsert_change_binding(&binding)
            .map_err(CompanionError::Store)?;

        // Capture sidecar trajectory with fail-closed `training_opt_in = false`.
        let trace_id = deterministic_uuid(
            "mabox-git-trace",
            &format!("{change_id}:{}:{now_ms}", pr.head_sha),
        );
        let node = TrajectoryAttemptNode {
            attempt_id: format!("pr-verify-{short_sha}"),
            parent_step_sha: Some(pr.base_sha.clone()),
            harness_ref: "pr-verifier".to_owned(),
            turns: Vec::new(),
            tool_io: vec![ToolIoEvent {
                seq: 1,
                tool: "mabox.exec".to_owned(),
                input_summary: verify_cmd,
                output_summary: format!("{}\n{}", exec_res.stdout, exec_res.stderr),
                exit_code: Some(exec_res.exit_code),
            }],
            step_commits: vec![pr.head_sha.clone()],
            verifier_exit_code: Some(exec_res.exit_code),
            verifier_passed: verified,
            selected: verified,
        };
        let tenant_id = self
            .store
            .get_repo_policy(&mirror.repo_id)
            .ok()
            .flatten()
            .map_or_else(|| self.default_tenant.clone(), |p| p.tenant_id);
        let trajectory = ExecutableTrajectory::new(
            trace_id.clone(),
            change_id.clone(),
            None,
            TrajectoryEnv {
                repo_commit: pr.head_sha.clone(),
                base_template_cas: base_template_id.clone(),
                harness_id_version: "pr-verifier".to_owned(),
                isolation_class: resolved.config.security.min_isolation.as_str().to_owned(),
            },
            vec![node],
            exec_res.attestation.clone(),
            now_ms,
        )
        .with_tenant(tenant_id);
        let blob = trajectory
            .encode_ndjson_zstd(&[])
            .map_err(CompanionError::Trajectory)?;
        let blob_cas_ref = self
            .cas
            .put_blob("traces", &blob)
            .map_err(CompanionError::Trajectory)?;
        let trace_rec = TrajectoryRecord {
            trace_id,
            change_id: change_id.clone(),
            base_template_cas: base_template_id.clone(),
            harness_ref: "pr-verifier".to_owned(),
            blob_cas_ref: blob_cas_ref.clone(),
            attempts_summary_json: serde_json::json!([{
                "harness": "pr-verifier",
                "exit_code": exec_res.exit_code,
                "verified": verified,
            }])
            .to_string(),
            human_diff_cas_ref: None,
            training_opt_in: false,
            created_at_ms: now_ms,
        };
        self.store
            .upsert_trajectory(&trace_rec)
            .map_err(CompanionError::Store)?;

        let mut comment_url = None;
        if mirror.sync_mode == MirrorSyncMode::Bidirectional {
            let observed_egress_hosts = exec_res
                .attestation
                .as_ref()
                .map_or_default(|a| a.egress_hosts.clone());
            let card = PrEvidenceCard {
                schema_version: 1,
                change_id: change_id.clone(),
                repo_id: mirror.repo_id.clone(),
                pr_number: pr.number,
                commit_sha: pr.head_sha.clone(),
                base_template_id,
                verified,
                verifier_exit_code: exec_res.exit_code,
                preview_url: Some(preview_service.url.clone()),
                preview_isolation_tier: Some(preview_service.isolation_class.as_str().to_owned()),
                checkpoint_id: checkpoint.as_ref().map(|c| c.checkpoint_id.clone()),
                trace_cas_ref: Some(blob_cas_ref),
                training_opt_in: false,
                observed_egress_hosts,
                attestation: exec_res.attestation,
            };
            let body = render_pr_evidence_comment(&card);
            let receipt = self
                .github
                .post_pr_comment(&mirror.owner, &mirror.repo, pr.number, &body)
                .await
                .map_err(CompanionError::GitHub)?;
            comment_url = Some(receipt.url);

            let commit_state = if verified { "success" } else { "failure" };
            let _ = self
                .github
                .set_commit_status(
                    &mirror.owner,
                    &mirror.repo,
                    &pr.head_sha,
                    CommitStatusPayload {
                        state: commit_state.to_owned(),
                        context: "mabox-git/verify".to_owned(),
                        description: if verified {
                            "Signed verification passed with Scale-to-Zero preview".to_owned()
                        } else {
                            format!("Verification failed (exit {})", exec_res.exit_code)
                        },
                        target_url: Some(preview_service.url),
                    },
                )
                .await;
        }

        Ok((change, comment_url))
    }

    /// Fans out N parallel `Attempt` sandboxes from the same `main` Golden Snapshot
    /// using orthogonal `HarnessCatalog` refs (`codex`, `claude-code`, `openma`, etc.)
    /// with ZERO `N x M` image builds, collects signed attestations, provisions a
    /// same-tier Scale-to-Zero live preview, and persists the sidecar exploration tree.
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError`] if the mirror or Golden Snapshot is missing,
    /// harnesses are empty, grant attenuation fails, or API calls fail.
    #[allow(clippy::too_many_lines)]
    pub async fn run_issue_multi_harness(
        &self,
        req: RunIssueRequest,
    ) -> Result<RunIssueResponse, CompanionError> {
        self.run_issue_multi_harness_with_grant(req, None).await
    }

    /// Runs multi-harness issue fan-out while enforcing an optional scoped [`Grant`].
    ///
    /// # Errors
    ///
    /// Fails closed with `403` if a provided/required grant is expired or lacks
    /// `sandbox.exec` / `repo.patch` at `StageWrite`.
    #[allow(clippy::too_many_lines)]
    pub async fn run_issue_multi_harness_with_grant(
        &self,
        req: RunIssueRequest,
        grant_id: Option<&str>,
    ) -> Result<RunIssueResponse, CompanionError> {
        let caller_grant =
            self.enforce_grant(grant_id, "sandbox.exec", CapabilityLevel::StageWrite, false)?;
        if let Some(ref g) = caller_grant {
            g.require_capability("repo.patch", CapabilityLevel::StageWrite, current_unix_ms())
                .map_err(CompanionError::Domain)?;
        }
        if req.harnesses.is_empty() {
            return Err(CompanionError::BadRequest(
                "at least one harness must be specified in --harnesses".to_owned(),
            ));
        }
        let mirror = self
            .store
            .get_mirror(&req.repo_id)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| {
                CompanionError::NotFound(format!("mirror {:?} not registered", req.repo_id))
            })?;
        let base_template_id = mirror.current_main_template_id.clone().ok_or_else(|| {
            CompanionError::BadRequest(format!(
                "mirror {} has no baked main Golden Snapshot yet",
                mirror.repo_id
            ))
        })?;
        let base_commit_sha = mirror
            .current_main_sha
            .clone()
            .unwrap_or_else(|| "0000000000000000000000000000000000000000".to_owned());

        let now_ms = current_unix_ms();
        let resolved = self
            .resolve_mirror_config(&mirror, &base_commit_sha)
            .await?;
        let runtime_policy = runtime_policy_from_config(&resolved);
        let has_local_pack = GitGateway::read_commit_files(
            &self.store,
            &self.pack_store,
            &mirror.repo_id,
            &base_commit_sha,
            &[],
        )
        .await
        .ok()
        .flatten()
        .is_some();

        let issue_num = parse_numeric_ref(&req.issue_id);
        let (title, description, owner) = if let Some(num) = issue_num
            && !has_local_pack
        {
            match self
                .github
                .fetch_issue(&mirror.owner, &mirror.repo, num)
                .await
            {
                Ok(issue) => (
                    issue.title,
                    req.prompt.clone().unwrap_or(issue.body),
                    req.owner.clone().unwrap_or(issue.author),
                ),
                Err(_) => (
                    format!("Issue {}", req.issue_id),
                    req.prompt.clone().unwrap_or_default(),
                    req.owner.clone().unwrap_or_else(|| "human".to_owned()),
                ),
            }
        } else {
            (
                format!("Issue {}", req.issue_id),
                req.prompt.clone().unwrap_or_default(),
                req.owner.clone().unwrap_or_else(|| "human".to_owned()),
            )
        };

        // 1. Create first-class Intent (independent of Git branch names, RFC-0004 §7 Slot 3).
        let intent_id = deterministic_uuid(
            "mabox-git-intent",
            &format!("{}:{}:{now_ms}", mirror.repo_id, req.issue_id),
        );
        let verify_cmd = req
            .verify_cmd
            .clone()
            .filter(|c| !c.trim().is_empty())
            .or_else(|| resolved.verify.clone())
            .unwrap_or_else(|| "true".to_owned());
        let intent = Intent {
            intent_id: intent_id.clone(),
            repo_id: mirror.repo_id.clone(),
            parent_intent_id: None,
            external_ref: req.issue_id.clone(),
            title,
            description: description.clone(),
            verifiers: if req.verify {
                vec![verify_cmd.clone()]
            } else {
                Vec::new()
            },
            repro_checkpoint_id: None,
            owner: owner.clone(),
            budget_max_attempts: u32::try_from(req.harnesses.len()).unwrap_or(u32::MAX),
            created_at_ms: now_ms,
        };
        self.store
            .upsert_intent(&intent)
            .map_err(CompanionError::Store)?;

        // 2. Create parent Human Grant (`Principal ∩ Ceiling ∩ Capabilities ∩ TTL`, RFC-0004 §7 Slot 2).
        let mut parent_caps = BTreeMap::new();
        parent_caps.insert("sandbox.exec".to_owned(), CapabilityLevel::StageWrite);
        parent_caps.insert("repo.patch".to_owned(), CapabilityLevel::StageWrite);
        parent_caps.insert("repo.main".to_owned(), CapabilityLevel::Read);
        let parent_grant = Grant {
            grant_id: deterministic_uuid("mabox-git-grant", &format!("{intent_id}:parent")),
            principal: Principal::Human {
                subject: owner.clone(),
                tenant: "default".to_owned(),
            },
            ceiling: CapabilityLevel::StageWrite,
            capabilities: parent_caps,
            issued_at_ms: now_ms,
            ttl_ms: DEFAULT_GRANT_TTL_MS,
        };
        self.store
            .upsert_grant(&parent_grant)
            .map_err(CompanionError::Store)?;

        // 3. Fan out N parallel attempts sharing the exact same `base_template_id`
        //    with orthogonal `HarnessCatalog` refs (zero `N x M` image builds).
        let mut join_set: JoinSet<Result<(usize, Attempt, TrajectoryAttemptNode), CompanionError>> =
            JoinSet::new();

        for (idx, harness_ref) in req.harnesses.iter().enumerate() {
            let mut child_caps = BTreeMap::new();
            child_caps.insert("sandbox.exec".to_owned(), CapabilityLevel::StageWrite);
            child_caps.insert("repo.patch".to_owned(), CapabilityLevel::StageWrite);
            let child_grant_id = deterministic_uuid(
                "mabox-git-grant",
                &format!("{intent_id}:{idx}:{harness_ref}"),
            );
            let child_grant = parent_grant
                .attenuate(
                    child_grant_id.clone(),
                    Principal::Agent {
                        harness: harness_ref.clone(),
                        model: "default".to_owned(),
                        version: "latest".to_owned(),
                        owner_subject: owner.clone(),
                    },
                    CapabilityLevel::StageWrite,
                    child_caps,
                    DEFAULT_GRANT_TTL_MS / 2,
                    now_ms,
                )
                .map_err(CompanionError::Domain)?;
            self.store
                .upsert_grant(&child_grant)
                .map_err(CompanionError::Store)?;

            let store = Arc::clone(&self.store);
            let pack_store = Arc::clone(&self.pack_store);
            let mabox = Arc::clone(&self.mabox);
            let cas = Arc::clone(&self.cas);
            let intent_id_cl = intent_id.clone();
            let repo_id_cl = mirror.repo_id.clone();
            let base_tmpl = base_template_id.clone();
            let base_sha = base_commit_sha.clone();
            let harness = harness_ref.clone();
            let policy = runtime_policy.clone();
            let verify_flag = req.verify;
            let verify_command = verify_cmd.clone();
            let solve_cmd_override = req.solve_cmd.clone();
            let issue_ref = req.issue_id.clone();
            let prompt_text = description.clone();

            join_set.spawn(async move {
                let attempt_id = deterministic_uuid(
                    "mabox-git-attempt",
                    &format!("{intent_id_cl}:{idx}:{harness}"),
                );
                let sandbox_id = format!(
                    "sb-{}-{}-{}",
                    sanitize_dns(&issue_ref),
                    sanitize_dns(&harness),
                    &attempt_id[..8]
                );
                let mut labels = BTreeMap::new();
                labels.insert("mabox.git/repo".to_owned(), repo_id_cl.clone());
                labels.insert("mabox.git/intent".to_owned(), intent_id_cl.clone());
                labels.insert("mabox.git/attempt".to_owned(), attempt_id.clone());
                labels.insert("mabox.git/harness".to_owned(), harness.clone());

                let _sb = mabox
                    .create_sandbox(CreateSandboxRequest {
                        sandbox_id: sandbox_id.clone(),
                        template_id: base_tmpl.clone(),
                        harness: Some(harness.clone()),
                        policy,
                        labels,
                    })
                    .await
                    .map_err(CompanionError::MaboxApi)?;

                // Step 1: resolve and execute real solver command (explicit `solve_cmd`,
                // `HarnessCatalog` `acp_command`, or direct harness executable).
                let solve_cmd = build_attempt_solve_command(
                    mabox.as_ref(),
                    &harness,
                    &issue_ref,
                    &prompt_text,
                    solve_cmd_override.as_deref(),
                )
                .await;
                let solve_exec = mabox
                    .exec_command(ExecCommandRequest {
                        sandbox_id: sandbox_id.clone(),
                        command: vec!["sh".to_owned(), "-lc".to_owned(), solve_cmd.clone()],
                        cwd: Some("/workspace".to_owned()),
                        timeout_ms: Some(120_000),
                    })
                    .await
                    .map_err(CompanionError::MaboxApi)?;

                // Step 2: run objective verifier if `--verify` is enabled.
                let (final_exec, verifier_passed) = if verify_flag && solve_exec.exit_code == 0 {
                    let v = mabox
                        .exec_command(ExecCommandRequest {
                            sandbox_id: sandbox_id.clone(),
                            command: vec![
                                "sh".to_owned(),
                                "-lc".to_owned(),
                                verify_command.clone(),
                            ],
                            cwd: Some("/workspace".to_owned()),
                            timeout_ms: Some(120_000),
                        })
                        .await
                        .map_err(CompanionError::MaboxApi)?;
                    let ok = v.exit_code == 0;
                    (v, ok)
                } else {
                    let ok = solve_exec.exit_code == 0;
                    (solve_exec.clone(), ok)
                };

                // Step 3: capture real Git diff, changed files, and materialize a real
                // Git commit + packfile into `PackStore` (zero hardcoded stubs).
                let captured = if solve_exec.exit_code == 0 {
                    capture_sandbox_git_diff(mabox.as_ref(), &sandbox_id, &base_sha).await?
                } else {
                    CapturedWorkspaceDiff::default()
                };

                let head_commit_sha = materialize_attempt_commit_in_pack_store(
                    store.as_ref(),
                    pack_store.as_ref(),
                    mabox.as_ref(),
                    &repo_id_cl,
                    &sandbox_id,
                    &attempt_id,
                    &harness,
                    &issue_ref,
                    &base_sha,
                    &captured.changed_files,
                    now_ms,
                )
                .await?;

                let checkpoint_id = if verifier_passed {
                    let cp = mabox
                        .checkpoint_sandbox(&sandbox_id, &format!("attempt-{harness}-verified"))
                        .await
                        .map_err(CompanionError::MaboxApi)?;
                    Some(cp.checkpoint_id)
                } else {
                    None
                };

                let patch_cas_ref = match captured.unified_diff {
                    Some(ref diff) if !diff.trim().is_empty() => Some(
                        cas.put_blob("patches", diff.as_bytes())
                            .map_err(CompanionError::Trajectory)?,
                    ),
                    _ => None,
                };
                let files_changed: Vec<String> = captured
                    .changed_files
                    .iter()
                    .map(|entry| entry.path.clone())
                    .collect();

                let effect = StagedEffect::GitPatch {
                    repo_id: repo_id_cl,
                    base_commit_sha: base_sha.clone(),
                    head_commit_sha: head_commit_sha.clone(),
                    patch_cas_ref,
                    files_changed,
                };

                let attempt = Attempt {
                    attempt_id: attempt_id.clone(),
                    intent_id: intent_id_cl,
                    parent_attempt_id: None,
                    grant_id: child_grant_id,
                    harness_ref: harness.clone(),
                    base_template_id: base_tmpl,
                    sandbox_id,
                    head_commit_sha: head_commit_sha.clone(),
                    checkpoint_id,
                    preview_url: None,
                    verifier_exit_code: Some(final_exec.exit_code),
                    attestation: final_exec.attestation.clone(),
                    staged_effects: vec![effect],
                    projected_git_ref: Some(format!(
                        "refs/live/{}-{}",
                        sanitize_dns(&issue_ref),
                        sanitize_dns(&harness)
                    )),
                    status: if verifier_passed {
                        AttemptStatus::Verified
                    } else {
                        AttemptStatus::Failed
                    },
                    created_at_ms: now_ms,
                };

                let mut tool_io = vec![ToolIoEvent {
                    seq: 1,
                    tool: format!("harness.{harness}"),
                    input_summary: solve_cmd,
                    output_summary: format!("{}\n{}", solve_exec.stdout, solve_exec.stderr),
                    exit_code: Some(solve_exec.exit_code),
                }];
                if verify_flag {
                    tool_io.push(ToolIoEvent {
                        seq: 2,
                        tool: "mabox.verify".to_owned(),
                        input_summary: verify_command,
                        output_summary: format!("{}\n{}", final_exec.stdout, final_exec.stderr),
                        exit_code: Some(final_exec.exit_code),
                    });
                }
                if let Some(ref diff_text) = captured.unified_diff
                    && !diff_text.trim().is_empty()
                {
                    let seq = u32::try_from(tool_io.len().saturating_add(1)).unwrap_or(u32::MAX);
                    tool_io.push(ToolIoEvent {
                        seq,
                        tool: "mabox.git_diff".to_owned(),
                        input_summary: format!("git diff {base_sha}..{head_commit_sha}"),
                        output_summary: diff_text.clone(),
                        exit_code: Some(0),
                    });
                }

                let trace_node = TrajectoryAttemptNode {
                    attempt_id,
                    parent_step_sha: Some(base_sha),
                    harness_ref: harness,
                    turns: vec![TrajectoryTurn {
                        seq: 1,
                        role: "user".to_owned(),
                        content: prompt_text,
                        timestamp_ms: now_ms,
                    }],
                    tool_io,
                    step_commits: vec![head_commit_sha],
                    verifier_exit_code: Some(final_exec.exit_code),
                    verifier_passed,
                    selected: false,
                };

                Ok((idx, attempt, trace_node))
            });
        }

        let mut results = Vec::with_capacity(req.harnesses.len());
        while let Some(joined) = join_set.join_next().await {
            let item = joined
                .map_err(|e| CompanionError::BadRequest(format!("attempt task panicked: {e}")))??;
            results.push(item);
        }
        results.sort_by_key(|(idx, _, _)| *idx);

        // Select winning passing attempt deterministically (first passing attempt in input order).
        let winning_pos = results
            .iter()
            .position(|(_, a, _)| a.status == AttemptStatus::Verified);

        let mut attempts = Vec::with_capacity(results.len());
        let mut trace_nodes = Vec::with_capacity(results.len());
        for (pos, (_, mut attempt, mut node)) in results.into_iter().enumerate() {
            if winning_pos == Some(pos) {
                attempt.status = AttemptStatus::Selected;
                node.selected = true;
            }
            self.store
                .upsert_attempt(&attempt)
                .map_err(CompanionError::Store)?;
            attempts.push(attempt);
            trace_nodes.push(node);
        }

        let chosen = winning_pos
            .map(|p| &attempts[p])
            .or_else(|| attempts.first())
            .ok_or_else(|| CompanionError::BadRequest("no attempts executed".to_owned()))?;
        let selected_attempt_id = winning_pos.map(|p| attempts[p].attempt_id.clone());

        // Provision same-tier Scale-to-Zero live preview (`min_replicas = 0`) for the winning attempt.
        let change_id = deterministic_uuid(
            "mabox-git-change",
            &format!("{}:intent:{intent_id}", mirror.repo_id),
        );
        let service_id = format!("mr-{}", &change_id[..8]);
        let revision_id = format!("rev-{}", &chosen.head_commit_sha[..10]);
        let domain = format!("{service_id}.{}", self.edge_base_domain);
        let preview_service = self
            .mabox
            .upsert_service(UpsertServiceRequest {
                service_id: service_id.clone(),
                revision_id: revision_id.clone(),
                template_id: base_template_id.clone(),
                checkpoint_id: chosen.checkpoint_id.clone(),
                domain,
                port: resolved.config.deploy.port.unwrap_or(DEFAULT_PREVIEW_PORT),
                min_isolation: resolved.config.security.min_isolation,
                min_replicas: 0,
                max_replicas: 4,
                scale_to_zero_mode: "pause".to_owned(),
                policy: runtime_policy,
            })
            .await
            .map_err(CompanionError::MaboxApi)?;

        let mut change = ChangeRecord {
            change_id: change_id.clone(),
            repo_id: mirror.repo_id.clone(),
            parent_change_id: None,
            intent_id: Some(intent_id.clone()),
            pr_number: req.pr_number,
            head_commit_sha: chosen.head_commit_sha.clone(),
            base_commit_sha: base_commit_sha.clone(),
            conflict_state: ConflictState::Clean,
            status: ChangeStatus::Verifying,
            staged_effects: chosen.staged_effects.clone(),
            updated_at_ms: now_ms,
        };
        if winning_pos.is_some() {
            change
                .transition(ChangeStatus::Ready, now_ms)
                .map_err(CompanionError::Domain)?;
        } else {
            change
                .transition(ChangeStatus::Draft, now_ms)
                .map_err(CompanionError::Domain)?;
        }
        self.store
            .upsert_change(&change)
            .map_err(CompanionError::Store)?;

        let binding = ChangeBinding {
            change_id: change_id.clone(),
            commit_sha: chosen.head_commit_sha.clone(),
            base_template_id: base_template_id.clone(),
            sandbox_id: Some(chosen.sandbox_id.clone()),
            harness_ref: Some(chosen.harness_ref.clone()),
            verified_checkpoint_id: chosen.checkpoint_id.clone(),
            preview_service_id: Some(preview_service.service_id.clone()),
            preview_revision_id: Some(preview_service.revision_id.clone()),
            preview_url: Some(preview_service.url.clone()),
            attestation_sig: chosen.attestation.as_ref().map(|a| a.signature_hex.clone()),
            attestation: chosen.attestation.clone(),
            updated_at_ms: now_ms,
        };
        self.store
            .upsert_change_binding(&binding)
            .map_err(CompanionError::Store)?;

        // Persist full multi-attempt exploration tree (including rejected siblings!)
        // to CAS (`traces/` prefix, zstd-NDJSON) with `training_opt_in = false`.
        let trace_id = deterministic_uuid("mabox-git-trace", &format!("{change_id}:{now_ms}"));
        let tenant_id = self
            .store
            .get_repo_policy(&mirror.repo_id)
            .ok()
            .flatten()
            .map_or_else(|| self.default_tenant.clone(), |p| p.tenant_id);
        let trajectory = ExecutableTrajectory::new(
            trace_id.clone(),
            change_id.clone(),
            Some(intent_id),
            TrajectoryEnv {
                repo_commit: chosen.head_commit_sha.clone(),
                base_template_cas: base_template_id.clone(),
                harness_id_version: chosen.harness_ref.clone(),
                isolation_class: resolved.config.security.min_isolation.as_str().to_owned(),
            },
            trace_nodes,
            chosen.attestation.clone(),
            now_ms,
        )
        .with_tenant(tenant_id);
        let blob = trajectory
            .encode_ndjson_zstd(&[])
            .map_err(CompanionError::Trajectory)?;
        let blob_cas_ref = self
            .cas
            .put_blob("traces", &blob)
            .map_err(CompanionError::Trajectory)?;

        let summary_json = serde_json::to_string(
            &attempts
                .iter()
                .map(|a| {
                    serde_json::json!({
                        "attempt_id": a.attempt_id,
                        "harness": a.harness_ref,
                        "status": a.status.as_str(),
                        "exit_code": a.verifier_exit_code,
                    })
                })
                .collect::<Vec<_>>(),
        )
        .unwrap_or_else(|_| "[]".to_owned());

        let traj_rec = TrajectoryRecord {
            trace_id: trace_id.clone(),
            change_id: change_id.clone(),
            base_template_cas: base_template_id.clone(),
            harness_ref: chosen.harness_ref.clone(),
            blob_cas_ref: blob_cas_ref.clone(),
            attempts_summary_json: summary_json,
            human_diff_cas_ref: None,
            training_opt_in: false,
            created_at_ms: now_ms,
        };
        self.store
            .upsert_trajectory(&traj_rec)
            .map_err(CompanionError::Store)?;

        let git_note = build_git_note(&change_id, &binding, &traj_rec);
        let _ = git_note
            .to_compact_json()
            .map_err(CompanionError::Trajectory)?;

        // Write back signed PR evidence comment if linked to a PR and mirror is bidirectional.
        if let Some(pr_num) = req.pr_number
            && mirror.sync_mode == MirrorSyncMode::Bidirectional
        {
            let card = PrEvidenceCard {
                schema_version: 1,
                change_id: change_id.clone(),
                repo_id: mirror.repo_id.clone(),
                pr_number: pr_num,
                commit_sha: chosen.head_commit_sha.clone(),
                base_template_id: base_template_id.clone(),
                verified: winning_pos.is_some(),
                verifier_exit_code: chosen.verifier_exit_code.unwrap_or(1),
                preview_url: Some(preview_service.url),
                preview_isolation_tier: Some(preview_service.isolation_class.as_str().to_owned()),
                checkpoint_id: chosen.checkpoint_id.clone(),
                trace_cas_ref: Some(blob_cas_ref),
                training_opt_in: false,
                observed_egress_hosts: chosen
                    .attestation
                    .as_ref()
                    .map_or_default(|a| a.egress_hosts.clone()),
                attestation: chosen.attestation.clone(),
            };
            let body = render_pr_evidence_comment(&card);
            let _ = self
                .github
                .post_pr_comment(&mirror.owner, &mirror.repo, pr_num, &body)
                .await
                .map_err(CompanionError::GitHub)?;
        }

        Ok(RunIssueResponse {
            intent,
            base_template_id,
            attempts,
            selected_attempt_id,
            change,
            binding,
            trajectory: traj_rec,
            git_note,
        })
    }

    /// Promotes a verified change to production or canary via
    /// `POST /v1/sandboxes/{id}/promote` (#124), using deterministic Tier-1 / Tier-2
    /// authoritative framework manifest translation (RFC-0003 §7.2).
    ///
    /// # Errors
    ///
    /// Fails closed if the change is missing, conflicted, lacks a sandbox,
    /// has an invalid canary percentage, or requests `isolate` without a valid
    /// Tier-1 / Tier-2 authoritative manifest.
    #[allow(clippy::too_many_lines)]
    pub async fn deploy_change(
        &self,
        change_ref: &str,
        req: DeployChangeRequest,
    ) -> Result<DeployChangeResponse, CompanionError> {
        self.deploy_change_with_grant(change_ref, req, None).await
    }

    /// Promotes a verified change while enforcing an optional scoped [`Grant`]
    /// and declarative `CommitGuard` / `NeedsDecision` gates.
    ///
    /// # Errors
    ///
    /// Returns `403` on expired/insufficient grant or `409 NeedsDecision` when a
    /// `CommitGuard` or open decision blocks autonomous deployment.
    #[allow(clippy::too_many_lines)]
    pub async fn deploy_change_with_grant(
        &self,
        change_ref: &str,
        req: DeployChangeRequest,
        grant_id: Option<&str>,
    ) -> Result<DeployChangeResponse, CompanionError> {
        let req_level = if req.prod {
            CapabilityLevel::DirectWrite
        } else {
            CapabilityLevel::StageWrite
        };
        let _ = self.enforce_grant(grant_id, "service.deploy", req_level, false)?;
        let change = self.resolve_change(change_ref)?;
        if change.conflict_state == ConflictState::Conflicted {
            return Err(CompanionError::Domain(DomainError::ConflictedChange(
                change.change_id,
            )));
        }
        let binding = self
            .store
            .get_latest_binding(&change.change_id)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| {
                CompanionError::NotFound(format!(
                    "no execution binding for change {}",
                    change.change_id
                ))
            })?;
        self.check_commit_guard(
            CommitGuardAction::Deploy { prod: req.prod },
            &change,
            Some(&binding),
        )?;
        let sandbox_id = binding.sandbox_id.clone().ok_or_else(|| {
            CompanionError::BadRequest(format!(
                "change {} has no live sandbox bound for promotion",
                change.change_id
            ))
        })?;

        let canary_weight_pct = match req.canary_pct {
            Some(pct) if (1..=100).contains(&pct) => pct,
            Some(bad) => {
                return Err(CompanionError::BadRequest(format!(
                    "--canary percentage must be in 1..=100, got {bad}"
                )));
            }
            None => 100,
        };

        let mirror = self
            .store
            .get_mirror(&change.repo_id)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| CompanionError::NotFound(format!("mirror {}", change.repo_id)))?;
        let resolved_cfg = self
            .resolve_mirror_config(&mirror, &change.head_commit_sha)
            .await
            .ok();
        let min_isolation = resolved_cfg
            .as_ref()
            .map_or(crate::config::IsolationFloor::MicroVm, |c| {
                c.config.security.min_isolation
            });

        let effective_mode = match req.mode {
            DeployMode::Auto => resolved_cfg
                .as_ref()
                .map_or(DeployMode::Auto, |c| c.config.deploy.mode),
            explicit => explicit,
        };

        let supplied_distill = req.distill_input.is_some();
        let (promote_mode, distill_res) = match effective_mode {
            DeployMode::Isolate => {
                let input = match req.distill_input {
                    Some(i) => i,
                    None => self.collect_sandbox_distill_input(&sandbox_id).await,
                };
                let res =
                    translate_authoritative_manifest(&input).map_err(CompanionError::Distill)?;
                (PromoteMode::Isolate, Some(res))
            }
            DeployMode::Service => (PromoteMode::Service, None),
            DeployMode::Auto => {
                let input = match req.distill_input {
                    Some(i) => i,
                    None => self.collect_sandbox_distill_input(&sandbox_id).await,
                };
                match translate_authoritative_manifest(&input) {
                    Ok(res) => (PromoteMode::Isolate, Some(res)),
                    Err(_) => (PromoteMode::Service, None),
                }
            }
        };

        // Ground `ControlServer` isolate distillation: `POST /v1/sandboxes/{id}/promote`
        // reads `/workspace/.mabox/output/manifest.json` from inside the sandbox, so
        // materialize translated Tier-2 (or caller-supplied) manifests before promoting.
        if promote_mode == PromoteMode::Isolate
            && let Some(ref res) = distill_res
            && (res.tier != DistillTier::Tier1Explicit || supplied_distill)
        {
            let manifest_json = serde_json::to_vec_pretty(&res.manifest).map_err(|err| {
                CompanionError::BadRequest(format!("serialize translated output manifest: {err}"))
            })?;
            let guest_manifest_path = format!("/workspace/{OUTPUT_MANIFEST_PATH}");
            match self
                .mabox
                .write_sandbox_file(&sandbox_id, &guest_manifest_path, &manifest_json)
                .await
            {
                Ok(()) => {}
                Err(err) if err.status == Some(501) => {}
                Err(err) => return Err(CompanionError::MaboxApi(err)),
            }
        }

        let service_id = if req.prod {
            sanitize_dns(&mirror.repo)
        } else {
            format!("preview-{}", &change.change_id[..8])
        };
        let domain = req
            .domain
            .or_else(|| resolved_cfg.and_then(|c| c.config.deploy.domain))
            .or_else(|| Some(format!("{service_id}.{}", self.edge_base_domain)));

        let promotion = self
            .mabox
            .promote_sandbox(
                &sandbox_id,
                PromoteSandboxRequest {
                    mode: promote_mode,
                    service_id,
                    domain,
                    min_isolation,
                    canary_weight_pct,
                    manifest: distill_res.as_ref().map(|d| d.manifest.clone()),
                    static_assets_only: distill_res.as_ref().is_some_and(|d| d.static_assets_only),
                },
            )
            .await
            .map_err(CompanionError::MaboxApi)?;

        Ok(DeployChangeResponse {
            change_id: change.change_id,
            promotion,
            distill: distill_res,
        })
    }

    /// Resolves the live sandbox and ACP WebSocket URL for `mabox git attach <mr>`.
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError::NotFound`] if the change or bound sandbox does not exist.
    pub fn resolve_attach_target(&self, change_ref: &str) -> Result<AttachTarget, CompanionError> {
        let change = self.resolve_change(change_ref)?;
        let binding = self
            .store
            .get_latest_binding(&change.change_id)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| {
                CompanionError::NotFound(format!(
                    "no binding found for change {}",
                    change.change_id
                ))
            })?;
        let sandbox_id = binding.sandbox_id.ok_or_else(|| {
            CompanionError::NotFound(format!(
                "no live sandbox bound to change {}",
                change.change_id
            ))
        })?;
        let stdio_ws_url = self.mabox.agent_stdio_ws_url(&sandbox_id);
        Ok(AttachTarget {
            change_id: change.change_id,
            pr_number: change.pr_number,
            sandbox_id,
            harness: binding.harness_ref,
            checkpoint_id: binding.verified_checkpoint_id,
            mabox_endpoint: self.mabox.endpoint().to_owned(),
            stdio_ws_url,
            guest_cwd: "/workspace".to_owned(),
        })
    }

    /// Inspects a change along with its bindings, attempts, preview URL, attestation,
    /// staged patch diff, trajectory, and compact `refs/notes/mabox`.
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError::NotFound`] if the change does not exist.
    pub fn get_change_detail(&self, change_ref: &str) -> Result<ChangeDetail, CompanionError> {
        let change = self.resolve_change(change_ref)?;
        let bindings = self
            .store
            .list_bindings_for_change(&change.change_id)
            .map_err(CompanionError::Store)?;
        let binding = bindings.first().cloned();
        let attempts = match &change.intent_id {
            Some(intent_id) => self
                .store
                .list_attempts_for_intent(intent_id)
                .map_err(CompanionError::Store)?,
            None => Vec::new(),
        };
        let preview_url = binding.as_ref().and_then(|b| b.preview_url.clone());
        let attestation = binding.as_ref().and_then(|b| b.attestation.clone());
        let patch_diff = change
            .staged_effects
            .iter()
            .find_map(|effect| match effect {
                StagedEffect::GitPatch {
                    patch_cas_ref: Some(cas_ref),
                    ..
                } => self
                    .cas
                    .get_blob(cas_ref)
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok()),
                _ => None,
            });
        let trajectory = self
            .store
            .get_latest_trajectory_for_change(&change.change_id)
            .map_err(CompanionError::Store)?;
        let git_note = match (&binding, &trajectory) {
            (Some(b), Some(t)) => Some(build_git_note(&change.change_id, b, t)),
            _ => None,
        };
        let verifications = self
            .store
            .list_verifications_for_change(&change.change_id)
            .map_err(CompanionError::Store)?;
        let reviews = self
            .store
            .list_reviews_for_change(&change.change_id)
            .map_err(CompanionError::Store)?;
        let decisions: Vec<DecisionRecord> = self
            .store
            .list_decisions(Some(&change.repo_id), None)
            .map_err(CompanionError::Store)?
            .into_iter()
            .filter(|d| {
                d.change_id.as_deref() == Some(change.change_id.as_str())
                    || (change.intent_id.is_some() && d.intent_id == change.intent_id)
            })
            .collect();
        Ok(ChangeDetail {
            change,
            binding,
            bindings,
            attempts,
            preview_url,
            attestation,
            patch_diff,
            trajectory,
            git_note,
            verifications,
            reviews,
            decisions,
        })
    }

    /// Lists persisted trajectories with summary metadata (`GET /v1/trajectories`).
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError::Store`] on database failure.
    pub fn list_trajectories(
        &self,
        repo_id_filter: Option<&str>,
    ) -> Result<Vec<TrajectorySummary>, CompanionError> {
        let records = self
            .store
            .list_trajectories(None)
            .map_err(CompanionError::Store)?;
        let mut out = Vec::with_capacity(records.len());
        for record in records {
            let change = self
                .store
                .get_change(&record.change_id)
                .map_err(CompanionError::Store)?;
            let repo_id = change.as_ref().map(|c| c.repo_id.clone());
            if let Some(filter) = repo_id_filter
                && repo_id.as_deref() != Some(filter)
            {
                continue;
            }
            let (attempts_count, passed_count, selected_harness) =
                summarize_attempts_json(&record.attempts_summary_json, &record.harness_ref);
            let has_human_feedback = record.human_diff_cas_ref.is_some();
            out.push(TrajectorySummary {
                record,
                repo_id,
                attempts_count,
                passed_count,
                selected_harness,
                has_human_feedback,
            });
        }
        out.reverse();
        Ok(out)
    }

    /// Returns a snapshot of the Speculative `CoW` Merge Queue (`GET /v1/merge-queue`),
    /// including queued changes, speculative chains (`main+MR1`, `main+MR1+MR2`, ...),
    /// evicted failures, and Per-Ref CAS `main` OID/version.
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError`] on store or lock failure.
    pub fn get_merge_queue_snapshot(
        &self,
        repo_id_filter: Option<&str>,
    ) -> Result<MergeQueueSnapshot, CompanionError> {
        let mirrors = self.store.list_mirrors().map_err(CompanionError::Store)?;
        let active_fsms: BTreeMap<String, ForgeMergeQueueFsm> = {
            let guard = self
                .merge_queues
                .lock()
                .map_err(|_| CompanionError::BadRequest("merge queue mutex poisoned".to_owned()))?;
            guard.clone()
        };

        let mut seen_repos = BTreeMap::new();
        for (repo_id, fsm) in active_fsms {
            if let Some(filter) = repo_id_filter
                && repo_id != filter
            {
                continue;
            }
            let view = build_repo_merge_queue_view(&fsm);
            seen_repos.insert(repo_id, view);
        }

        for mirror in mirrors {
            if let Some(filter) = repo_id_filter
                && mirror.repo_id != filter
            {
                continue;
            }
            if seen_repos.contains_key(&mirror.repo_id) {
                continue;
            }
            let main_ref_name = format!("refs/heads/{}", mirror.default_branch);
            let main_ref = self
                .store
                .get_git_ref(&mirror.repo_id, &main_ref_name)
                .map_err(CompanionError::Store)?;
            let main_oid = main_ref
                .as_ref()
                .map(|r| r.oid.clone())
                .or_else(|| mirror.current_main_sha.clone())
                .unwrap_or_else(|| ZERO_OID.to_owned());
            let main_ver = main_ref.as_ref().map_or(0, |r| r.version);
            let repo_changes = self
                .store
                .list_changes(Some(&mirror.repo_id))
                .map_err(CompanionError::Store)?;
            let queued_changes: Vec<ForgeChangeNode> = repo_changes
                .iter()
                .filter(|c| c.status == ChangeStatus::Queued)
                .map(|c| ForgeChangeNode {
                    change_id: c.change_id.clone(),
                    repo_id: c.repo_id.clone(),
                    parent_change_id: c.parent_change_id.clone(),
                    head_commit_sha: c.head_commit_sha.clone(),
                    base_commit_sha: c.base_commit_sha.clone(),
                    conflict_state: c.conflict_state,
                    status: c.status,
                    freshness: VerificationFreshness::Current,
                    revision: 1,
                    review_comments: Vec::new(),
                    binding_ref: None,
                    attestation_sig: None,
                })
                .collect();

            seen_repos.insert(
                mirror.repo_id.clone(),
                RepoMergeQueueView {
                    repo_id: mirror.repo_id,
                    default_branch: mirror.default_branch,
                    main_head_oid: main_oid,
                    main_ref_version: main_ver,
                    golden_template_id: mirror.current_main_template_id.unwrap_or_default(),
                    max_speculative_depth: crate::merge_queue::DEFAULT_MAX_SPECULATIVE_DEPTH,
                    queued_changes,
                    speculative_chains: Vec::new(),
                    evicted_changes: Vec::new(),
                },
            );
        }

        Ok(MergeQueueSnapshot {
            queues: seen_repos.into_values().collect(),
        })
    }

    /// Lists all Per-Ref CAS refs plus virtual `refs/live/*`, projected `refs/changes/*`,
    /// and `refs/notes/mabox` for `{owner}/{repo}` (`GET /v1/repos/{owner}/{repo}/refs`).
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError`] on invalid repo slug or store error.
    pub async fn list_repo_refs(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<RepoRefsResponse, CompanionError> {
        let (clean_owner, clean_repo) =
            parse_repo_slug(&format!("{owner}/{repo}")).map_err(CompanionError::Domain)?;
        let repo_id = format!("{clean_owner}/{clean_repo}");

        let persisted = self
            .store
            .list_git_refs(&repo_id)
            .map_err(CompanionError::Store)?;
        let mut by_name: BTreeMap<String, RepoRefView> = BTreeMap::new();
        for rec in persisted {
            let category = classify_git_ref(&rec.ref_name).to_owned();
            by_name.insert(
                rec.ref_name.clone(),
                RepoRefView {
                    ref_name: rec.ref_name,
                    oid: rec.oid,
                    version: rec.version,
                    category,
                    is_virtual: false,
                },
            );
        }

        // Project refs/changes/<id>/head & refs/notes/mabox from Forge state when not already persisted.
        let changes = self
            .store
            .list_changes(Some(&repo_id))
            .map_err(CompanionError::Store)?;
        let mut latest_note_oid: Option<String> = None;
        for change in changes {
            let ref_name = format!("refs/changes/{}/head", change.change_id);
            by_name
                .entry(ref_name.clone())
                .or_insert_with(|| RepoRefView {
                    ref_name,
                    oid: change.head_commit_sha.clone(),
                    version: 1,
                    category: "changes".to_owned(),
                    is_virtual: false,
                });
            if latest_note_oid.is_none()
                && self
                    .store
                    .get_latest_trajectory_for_change(&change.change_id)
                    .ok()
                    .flatten()
                    .is_some()
            {
                latest_note_oid = Some(change.head_commit_sha);
            }
        }
        if let Some(note_oid) = latest_note_oid {
            by_name
                .entry("refs/notes/mabox".to_owned())
                .or_insert(RepoRefView {
                    ref_name: "refs/notes/mabox".to_owned(),
                    oid: note_oid,
                    version: 1,
                    category: "notes".to_owned(),
                    is_virtual: false,
                });
        }

        // Synthesize virtual read-only `refs/live/*` (0 VM boot).
        for live in self.synthesize_repo_live_refs(&repo_id).await {
            by_name.insert(
                live.ref_name.clone(),
                RepoRefView {
                    ref_name: live.ref_name,
                    oid: live.commit_oid,
                    version: 0,
                    category: "live".to_owned(),
                    is_virtual: true,
                },
            );
        }

        Ok(RepoRefsResponse {
            repo_id,
            refs: by_name.into_values().collect(),
        })
    }

    /// Lists immutable `git_wal` entries and CHBL hot pack cache telemetry for
    /// `{owner}/{repo}` (`GET /v1/repos/{owner}/{repo}/wal`).
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError`] on invalid repo slug or store error.
    pub fn list_repo_wal(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<RepoWalResponse, CompanionError> {
        let (clean_owner, clean_repo) =
            parse_repo_slug(&format!("{owner}/{repo}")).map_err(CompanionError::Domain)?;
        let repo_id = format!("{clean_owner}/{clean_repo}");
        let wal = self
            .store
            .list_git_wal(&repo_id)
            .map_err(CompanionError::Store)?;
        let pack_cache = self.pack_store.cache_stats();
        Ok(RepoWalResponse {
            repo_id,
            wal,
            pack_cache,
        })
    }

    /// Inspects a persisted trajectory by `trace_id` (decoding its redacted zstd-NDJSON blob).
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError::NotFound`] or [`CompanionError::Trajectory`].
    pub fn get_trajectory_detail(
        &self,
        trace_id: &str,
    ) -> Result<TrajectoryDetail, CompanionError> {
        let record = self
            .store
            .get_trajectory(trace_id)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| {
                CompanionError::NotFound(format!("trajectory {trace_id:?} not found"))
            })?;
        let blob = self
            .cas
            .get_blob(&record.blob_cas_ref)
            .map_err(CompanionError::Trajectory)?;
        let trajectory =
            ExecutableTrajectory::decode_ndjson_zstd(&blob).map_err(CompanionError::Trajectory)?;
        let binding = self
            .store
            .get_latest_binding(&record.change_id)
            .map_err(CompanionError::Store)?
            .unwrap_or(ChangeBinding {
                change_id: record.change_id.clone(),
                commit_sha: trajectory.env.repo_commit.clone(),
                base_template_id: record.base_template_cas.clone(),
                sandbox_id: None,
                harness_ref: Some(record.harness_ref.clone()),
                verified_checkpoint_id: None,
                preview_service_id: None,
                preview_revision_id: None,
                preview_url: None,
                attestation_sig: None,
                attestation: None,
                updated_at_ms: record.created_at_ms,
            });
        let git_note = build_git_note(&record.change_id, &binding, &record);
        Ok(TrajectoryDetail {
            record,
            trajectory,
            git_note,
        })
    }

    /// Appends human review comments / `mabox acp` takeover diff to the change's
    /// sidecar trajectory (redacting secrets and preserving `training_opt_in = false`).
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError`] if the change or trajectory is missing.
    pub fn record_human_feedback(
        &self,
        change_ref: &str,
        feedback: HumanFeedback,
    ) -> Result<TrajectoryRecord, CompanionError> {
        let change = self.resolve_change(change_ref)?;
        let mut rec = self
            .store
            .get_latest_trajectory_for_change(&change.change_id)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| {
                CompanionError::NotFound(format!(
                    "no trajectory recorded for change {}",
                    change.change_id
                ))
            })?;
        let raw_blob = self
            .cas
            .get_blob(&rec.blob_cas_ref)
            .map_err(CompanionError::Trajectory)?;
        let mut traj = ExecutableTrajectory::decode_ndjson_zstd(&raw_blob)
            .map_err(CompanionError::Trajectory)?;

        for comment in feedback.review_comments {
            traj.human_feedback
                .review_comments
                .push(redact_secrets(&comment, &[]));
        }
        if let Some(diff) = feedback.takeover_acp_diff {
            let clean_diff = redact_secrets(&diff, &[]);
            let compressed_diff = zstd::encode_all(clean_diff.as_bytes(), 3).map_err(|e| {
                CompanionError::Trajectory(TrajectoryError::Compression(e.to_string()))
            })?;
            let diff_cas = self
                .cas
                .put_blob("diffs", &compressed_diff)
                .map_err(CompanionError::Trajectory)?;
            rec.human_diff_cas_ref = Some(diff_cas);
            traj.human_feedback.takeover_acp_diff = Some(clean_diff);
        }
        if let Some(merged) = feedback.final_merged_commit {
            traj.human_feedback.final_merged_commit = Some(merged);
        }

        let updated_blob = traj
            .encode_ndjson_zstd(&[])
            .map_err(CompanionError::Trajectory)?;
        let rec_blob_ref = self
            .cas
            .put_blob("traces", &updated_blob)
            .map_err(CompanionError::Trajectory)?;
        rec.blob_cas_ref = rec_blob_ref;
        self.store
            .upsert_trajectory(&rec)
            .map_err(CompanionError::Store)?;
        Ok(rec)
    }

    // ========================================================================
    // Phase 2A — Cloud-Native Stateless Git Smart HTTP Gateway & `refs/live/*`
    // ========================================================================

    /// Handles `GET /git/{owner}/{repo}.git/info/refs?service=...`, advertising
    /// `refs/heads/*`, `refs/changes/<id>/head`, `refs/mabox/steps/<branch>/*`,
    /// `refs/notes/mabox`, and on-demand synthesized read-only `refs/live/<branch>`.
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError`] on invalid repo slug or storage errors.
    pub async fn git_info_refs(
        &self,
        owner: &str,
        repo: &str,
        service: GitService,
    ) -> Result<SmartHttpResponse, CompanionError> {
        let (clean_owner, clean_repo) =
            parse_repo_slug(&format!("{owner}/{repo}")).map_err(CompanionError::Domain)?;
        let repo_id = format!("{clean_owner}/{clean_repo}");
        let default_branch = self
            .store
            .get_mirror(&repo_id)
            .map_err(CompanionError::Store)?
            .map_or_else(|| "main".to_owned(), |m| m.default_branch);

        let live_refs: Vec<AdvertisedRef> = self
            .synthesize_repo_live_refs(&repo_id)
            .await
            .into_iter()
            .map(|lr| AdvertisedRef {
                ref_name: lr.ref_name,
                oid: lr.commit_oid,
            })
            .collect();

        let advertised = GitGateway::collect_advertised_refs(&self.store, &repo_id, &live_refs)
            .map_err(CompanionError::GitGateway)?;
        encode_info_refs_response(service, &default_branch, &advertised)
            .map_err(CompanionError::GitGateway)
    }

    /// Handles `POST /git/{owner}/{repo}.git/git-receive-pack` with immutable
    /// Pack/WAL storage and atomic Per-Ref CAS (zero `.git/packed-refs` locks).
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError`] on invalid repo slug, corrupt packfiles,
    /// read-only `refs/live/*` push, or storage failure.
    pub async fn git_receive_pack(
        &self,
        owner: &str,
        repo: &str,
        body: &[u8],
    ) -> Result<ReceivePackOutcome, CompanionError> {
        let (clean_owner, clean_repo) =
            parse_repo_slug(&format!("{owner}/{repo}")).map_err(CompanionError::Domain)?;
        let now_ms = current_unix_ms();
        GitGateway::handle_receive_pack(
            &self.store,
            &self.pack_store,
            &clean_owner,
            &clean_repo,
            body,
            now_ms,
        )
        .await
        .map_err(CompanionError::GitGateway)
    }

    /// Handles `POST /git/{owner}/{repo}.git/git-upload-pack`, serving objects
    /// from immutable CAS/CHBL packs plus on-demand synthesized `refs/live/<branch>`.
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError`] on invalid repo slug, missing OID, or pack error.
    pub async fn git_upload_pack(
        &self,
        owner: &str,
        repo: &str,
        body: &[u8],
    ) -> Result<SmartHttpResponse, CompanionError> {
        let (clean_owner, clean_repo) =
            parse_repo_slug(&format!("{owner}/{repo}")).map_err(CompanionError::Domain)?;
        let repo_id = format!("{clean_owner}/{clean_repo}");
        let mut live_objects: Vec<GitObject> = Vec::new();
        for lr in self.synthesize_repo_live_refs(&repo_id).await {
            live_objects.extend(lr.objects);
        }
        GitGateway::handle_upload_pack(&self.store, &self.pack_store, &repo_id, body, &live_objects)
            .await
            .map_err(CompanionError::GitGateway)
    }

    /// Synthesizes all valid read-only virtual `refs/live/<branch>` commits for
    /// `repo_id` from `Dormant` sandboxes (**0 VM boot**). Any sandbox whose
    /// `dormant_upper/` fails security validation is skipped fail-closed.
    pub async fn synthesize_repo_live_refs(&self, repo_id: &str) -> Vec<SynthesizedLiveRef> {
        let Ok(attempts) = self.store.list_attempts_for_repo(repo_id) else {
            return Vec::new();
        };
        let base_main = self
            .store
            .get_mirror(repo_id)
            .ok()
            .flatten()
            .and_then(|m| m.current_main_sha);

        let mut synthesized = Vec::new();
        for att in attempts {
            let Some(ref_name) = att.projected_git_ref.as_deref() else {
                continue;
            };
            let Some(branch) = ref_name.strip_prefix("refs/live/") else {
                continue;
            };
            if let Ok(live) = synthesize_live_ref(
                self.mabox.as_ref(),
                &att.sandbox_id,
                branch,
                "/workspace",
                base_main.as_deref(),
                &self.live_limits,
            )
            .await
            {
                synthesized.push(live);
            }
        }
        synthesized
    }

    // ========================================================================
    // Phase 2B — Speculative CoW Merge Queue (`POST /v1/changes/{id}/merge`)
    // ========================================================================

    /// Enqueues a change into the repository's pure Sans-I/O [`ForgeMergeQueueFsm`],
    /// plans parallel speculative `CoW` verification forks from the warm `main` Golden
    /// Snapshot, runs verification via [`MaboxPublicApiClient`], and commits `main`
    /// atomically via Per-Ref CAS (retrying cleanly on concurrent `main` advancement).
    ///
    /// # Errors
    ///
    /// Fails closed on conflicted changes, missing bindings/templates, stacked DAG
    /// violations, verification failure, or API errors.
    #[allow(clippy::too_many_lines)]
    pub async fn merge_change(
        &self,
        change_ref: &str,
        req: MergeChangeRequest,
    ) -> Result<MergeChangeResponse, CompanionError> {
        self.merge_change_with_grant(change_ref, req, None).await
    }

    /// Drives a change through the Speculative `CoW` Merge Queue while enforcing
    /// an optional scoped [`Grant`] (`repo.main: DirectWrite`) and declarative
    /// `CommitGuard` / `NeedsDecision` gates.
    ///
    /// # Errors
    ///
    /// Returns `403` on expired/insufficient grant, `409 NeedsDecision` when a
    /// `CommitGuard` or open decision blocks autonomous merge, or `409`/`400`/`502`
    /// on conflict/verification/API failure.
    #[allow(clippy::too_many_lines)]
    pub async fn merge_change_with_grant(
        &self,
        change_ref: &str,
        req: MergeChangeRequest,
        grant_id: Option<&str>,
    ) -> Result<MergeChangeResponse, CompanionError> {
        const MAX_CAS_RETRIES: u32 = 3;

        let _ = self.enforce_grant(grant_id, "repo.main", CapabilityLevel::DirectWrite, false)?;
        let change = self.resolve_change(change_ref)?;
        if change.conflict_state != ConflictState::Clean {
            return Err(CompanionError::MergeQueue(
                MergeQueueError::ConflictedChange(change.change_id),
            ));
        }
        let latest_binding = self
            .store
            .get_latest_binding(&change.change_id)
            .map_err(CompanionError::Store)?;
        self.check_commit_guard(CommitGuardAction::Merge, &change, latest_binding.as_ref())?;

        let mirror = self
            .store
            .get_mirror(&change.repo_id)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| CompanionError::NotFound(format!("mirror {}", change.repo_id)))?;
        let main_ref_name = format!("refs/heads/{}", mirror.default_branch);
        let main_ref = self
            .store
            .get_git_ref(&mirror.repo_id, &main_ref_name)
            .map_err(CompanionError::Store)?;
        let initial_main_oid = main_ref
            .as_ref()
            .map(|r| r.oid.clone())
            .or_else(|| mirror.current_main_sha.clone())
            .unwrap_or_else(|| ZERO_OID.to_owned());
        let initial_main_version = main_ref.as_ref().map_or(0, |r| r.version);
        let golden_template_id = mirror
            .current_main_template_id
            .clone()
            .or_else(|| {
                self.store
                    .get_latest_binding(&change.change_id)
                    .ok()
                    .flatten()
                    .map(|b| b.base_template_id)
            })
            .ok_or_else(|| {
                CompanionError::BadRequest(format!(
                    "repo {} has no baked main Golden Snapshot for speculative CoW merge queue",
                    mirror.repo_id
                ))
            })?;

        let resolved_cfg = self
            .resolve_mirror_config(&mirror, &initial_main_oid)
            .await
            .ok();
        let verify_cmd = req
            .verify_cmd
            .or_else(|| resolved_cfg.as_ref().and_then(|c| c.verify.clone()))
            .unwrap_or_else(|| "true".to_owned());
        let runtime_policy = resolved_cfg.as_ref().map_or_else(
            || crate::mabox_api::SandboxRuntimePolicy {
                min_isolation: crate::config::IsolationFloor::MicroVm,
                allow_hosts: Vec::new(),
                hide_paths: crate::config::DEFAULT_HIDDEN_PATHS
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
                secrets: BTreeMap::new(),
            },
            runtime_policy_from_config,
        );

        let all_repo_changes = self
            .store
            .list_changes(Some(&mirror.repo_id))
            .map_err(CompanionError::Store)?;

        let mut plans = self.enqueue_and_plan_speculations(
            &mirror.repo_id,
            &mirror.default_branch,
            &initial_main_oid,
            initial_main_version,
            &golden_template_id,
            &all_repo_changes,
            &change.change_id,
        )?;

        let mut cas_retries = 0_u32;
        let mut last_spec_id = 0_u64;
        let mut spec_pack_refs: BTreeMap<String, String> = BTreeMap::new();

        loop {
            for plan in &plans {
                last_spec_id = plan.speculation_id;
                let (passed, candidate_oid, pack_cas_ref, fail_reason) = self
                    .execute_speculative_cow_plan(
                        &mirror.repo_id,
                        plan,
                        &verify_cmd,
                        &runtime_policy,
                    )
                    .await?;
                if let (Some(oid), Some(pack_ref)) = (&candidate_oid, pack_cas_ref) {
                    spec_pack_refs.insert(oid.clone(), pack_ref);
                }

                let resolution = self.record_speculation_in_fsm(
                    &mirror.repo_id,
                    plan.speculation_id,
                    passed,
                    candidate_oid,
                    fail_reason,
                )?;

                if resolution.evicted_changes.contains(&change.change_id) {
                    let mut reverted = change.clone();
                    reverted.status = ChangeStatus::Draft;
                    reverted.updated_at_ms = current_unix_ms();
                    self.store
                        .upsert_change(&reverted)
                        .map_err(CompanionError::Store)?;
                    return Ok(MergeChangeResponse {
                        change_id: change.change_id,
                        repo_id: mirror.repo_id,
                        status: ChangeStatus::Draft,
                        merged_commit_sha: None,
                        main_ref_version: initial_main_version,
                        speculation_id: plan.speculation_id,
                        cas_retries,
                        evicted_changes: resolution.evicted_changes,
                    });
                }
            }

            let Some(intent) = self.next_cas_commit_for_repo(&mirror.repo_id)? else {
                return Ok(MergeChangeResponse {
                    change_id: change.change_id,
                    repo_id: mirror.repo_id,
                    status: ChangeStatus::Queued,
                    merged_commit_sha: None,
                    main_ref_version: initial_main_version,
                    speculation_id: last_spec_id,
                    cas_retries,
                    evicted_changes: Vec::new(),
                });
            };

            let expected_ref =
                (intent.expected_main_oid != ZERO_OID).then_some(intent.expected_main_oid.as_str());
            let pack_cas_ref = spec_pack_refs
                .get(&intent.new_main_oid)
                .ok_or_else(|| {
                    CompanionError::BadRequest(format!(
                        "speculative merge commit {} is missing its persisted PackStore CAS ref",
                        intent.new_main_oid
                    ))
                })?
                .clone();
            let now_ms = current_unix_ms();
            match self.store.cas_update_git_ref(
                &mirror.repo_id,
                &main_ref_name,
                expected_ref,
                &intent.new_main_oid,
                &pack_cas_ref,
                now_ms,
            ) {
                Ok((updated_ref, _wal)) => {
                    self.finish_cas_commit_in_fsm(
                        &mirror.repo_id,
                        &intent.change_id,
                        &updated_ref.oid,
                        updated_ref.version,
                    )?;
                    let mut merged_change = change.clone();
                    merged_change.status = ChangeStatus::Merged;
                    merged_change.head_commit_sha.clone_from(&updated_ref.oid);
                    merged_change.updated_at_ms = now_ms;
                    self.store
                        .upsert_change(&merged_change)
                        .map_err(CompanionError::Store)?;

                    let mut updated_mirror = mirror.clone();
                    updated_mirror.current_main_sha = Some(updated_ref.oid.clone());
                    updated_mirror.last_synced_at_ms = now_ms;
                    self.store
                        .upsert_mirror(&updated_mirror)
                        .map_err(CompanionError::Store)?;

                    return Ok(MergeChangeResponse {
                        change_id: intent.change_id,
                        repo_id: mirror.repo_id,
                        status: ChangeStatus::Merged,
                        merged_commit_sha: Some(updated_ref.oid),
                        main_ref_version: updated_ref.version,
                        speculation_id: intent.speculation_id,
                        cas_retries,
                        evicted_changes: Vec::new(),
                    });
                }
                Err(StoreError::CasMismatch { actual, .. }) => {
                    if cas_retries >= MAX_CAS_RETRIES {
                        return Err(CompanionError::Store(StoreError::CasMismatch {
                            ref_name: main_ref_name,
                            expected: expected_ref.map(str::to_owned),
                            actual,
                        }));
                    }
                    cas_retries += 1;
                    let fresh_ref = self
                        .store
                        .get_git_ref(&mirror.repo_id, &main_ref_name)
                        .map_err(CompanionError::Store)?;
                    let actual_oid = fresh_ref
                        .as_ref()
                        .map(|r| r.oid.clone())
                        .or(actual)
                        .unwrap_or_else(|| ZERO_OID.to_owned());
                    let actual_ver = fresh_ref.as_ref().map_or(0, |r| r.version);
                    plans =
                        self.handle_cas_conflict_in_fsm(&mirror.repo_id, actual_oid, actual_ver)?;
                }
                Err(err) => return Err(CompanionError::Store(err)),
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn execute_speculative_cow_plan(
        &self,
        repo_id: &str,
        plan: &SpeculativeForkPlan,
        verify_cmd: &str,
        runtime_policy: &crate::mabox_api::SandboxRuntimePolicy,
    ) -> Result<(bool, Option<String>, Option<String>, Option<String>), CompanionError> {
        // 1. Perform a real pure-Rust 3-way Git tree merge over indexed `PackStore`
        //    Range-GETs (zero full-WAL replay, safe across pack compaction!) so conflicts
        //    fail closed before wasting sandbox compute and the resulting merge commit +
        //    packfile is 100% fetchable via native `git fetch`.
        let mut obj_cache: BTreeMap<[u8; 20], GitObject> = BTreeMap::new();
        let base_tree = match parse_oid_hex(&plan.base_main_oid) {
            Ok(oid) => GitGateway::flatten_commit_tree_indexed(
                &self.store,
                &self.pack_store,
                repo_id,
                &oid,
                &mut obj_cache,
            )
            .await
            .map_err(CompanionError::GitGateway)?
            .unwrap_or_default(),
            Err(_) => BTreeMap::new(),
        };

        let mut merged_tree = base_tree.clone();
        let mut merge_parents: Vec<String> = Vec::new();
        if plan.base_main_oid != ZERO_OID && parse_oid_hex(&plan.base_main_oid).is_ok() {
            merge_parents.push(plan.base_main_oid.clone());
        }

        for (cid, head_sha) in &plan.included_changes {
            if let Ok(head_oid) = parse_oid_hex(head_sha)
                && let Some(theirs_tree) = GitGateway::flatten_commit_tree_indexed(
                    &self.store,
                    &self.pack_store,
                    repo_id,
                    &head_oid,
                    &mut obj_cache,
                )
                .await
                .map_err(CompanionError::GitGateway)?
            {
                let mut change_base_oid = self
                    .store
                    .get_change(cid)
                    .map_err(CompanionError::Store)?
                    .and_then(|chg| parse_oid_hex(&chg.base_commit_sha).ok());
                let mut change_base_tree = None;
                if let Some(oid) = change_base_oid {
                    change_base_tree = GitGateway::flatten_commit_tree_indexed(
                        &self.store,
                        &self.pack_store,
                        repo_id,
                        &oid,
                        &mut obj_cache,
                    )
                    .await
                    .map_err(CompanionError::GitGateway)?;
                }
                if change_base_tree.is_none() {
                    change_base_oid = obj_cache
                        .get(&head_oid)
                        .and_then(|commit| extract_commit_parents(commit).into_iter().next());
                    if let Some(oid) = change_base_oid {
                        change_base_tree = GitGateway::flatten_commit_tree_indexed(
                            &self.store,
                            &self.pack_store,
                            repo_id,
                            &oid,
                            &mut obj_cache,
                        )
                        .await
                        .map_err(CompanionError::GitGateway)?;
                    }
                }
                let change_base_tree = change_base_tree.unwrap_or_else(|| base_tree.clone());

                match three_way_merge_trees(&change_base_tree, &merged_tree, &theirs_tree) {
                    Ok(next_tree) => merged_tree = next_tree,
                    Err(conflicts) => {
                        return Ok((
                            false,
                            None,
                            None,
                            Some(format!("merge conflict on: {}", conflicts.join(", "))),
                        ));
                    }
                }
                if !merge_parents.iter().any(|p| p == head_sha) {
                    merge_parents.push(head_sha.clone());
                }
            }
        }

        let sb_id = format!("sb-mq-{}-s{}", sanitize_dns(repo_id), plan.speculation_id);
        let mut labels = BTreeMap::new();
        labels.insert("mabox.git/repo".to_owned(), repo_id.to_owned());
        labels.insert(
            "mabox.git/role".to_owned(),
            "speculative-merge-queue".to_owned(),
        );
        labels.insert(
            "mabox.git/speculation".to_owned(),
            plan.speculation_id.to_string(),
        );

        let _sb = self
            .mabox
            .create_sandbox(CreateSandboxRequest {
                sandbox_id: sb_id.clone(),
                template_id: plan.base_template_id.clone(),
                harness: None,
                policy: runtime_policy.clone(),
                labels,
            })
            .await
            .map_err(CompanionError::MaboxApi)?;

        // 2. Materialize merged workspace deltas into the speculative CoW sandbox
        //    before executing `verify_cmd`.
        let mut deleted_paths: Vec<String> = Vec::new();
        for rel_path in base_tree.keys() {
            if !merged_tree.contains_key(rel_path) {
                deleted_paths.push(rel_path.clone());
            }
        }
        if !deleted_paths.is_empty() {
            let rm_args = deleted_paths
                .iter()
                .map(|p| shell_quote(p))
                .collect::<Vec<_>>()
                .join(" ");
            let _ = self
                .mabox
                .exec_command(ExecCommandRequest {
                    sandbox_id: sb_id.clone(),
                    command: vec![
                        "sh".to_owned(),
                        "-lc".to_owned(),
                        format!("rm -f -- {rm_args}"),
                    ],
                    cwd: Some("/workspace".to_owned()),
                    timeout_ms: Some(30_000),
                })
                .await
                .map_err(CompanionError::MaboxApi)?;
        }
        for (rel_path, entry) in &merged_tree {
            if base_tree.get(rel_path) != Some(entry)
                && let Some(blob) = GitGateway::read_object_by_oid(
                    &self.store,
                    &self.pack_store,
                    repo_id,
                    &entry.1,
                    &mut obj_cache,
                )
                .await
                .map_err(CompanionError::GitGateway)?
            {
                let guest_path = format!("/workspace/{rel_path}");
                match self
                    .mabox
                    .write_sandbox_file(&sb_id, &guest_path, &blob.data)
                    .await
                {
                    Ok(()) => {}
                    Err(err) if err.status == Some(501) => {}
                    Err(err) => return Err(CompanionError::MaboxApi(err)),
                }
            }
        }

        let exec = self
            .mabox
            .exec_command(ExecCommandRequest {
                sandbox_id: sb_id.clone(),
                command: vec!["sh".to_owned(), "-lc".to_owned(), verify_cmd.to_owned()],
                cwd: Some("/workspace".to_owned()),
                timeout_ms: Some(120_000),
            })
            .await
            .map_err(CompanionError::MaboxApi)?;

        if exec.exit_code == 0 {
            let _cp = self
                .mabox
                .checkpoint_sandbox(&sb_id, &format!("mq-spec-{}", plan.speculation_id))
                .await
                .map_err(CompanionError::MaboxApi)?;

            // 3. Build real Git tree + merge commit objects and store immutable `.pack`
            //    in `PackStore` so Per-Ref CAS points to a real, fetchable Git commit.
            let (root_tree, tree_objs) = build_tree_hierarchy_from_files(&merged_tree);
            let unix_secs = current_unix_ms() / 1_000;
            let author =
                format!("mabox-git merge-queue <merge-queue@mabox.local> {unix_secs} +0000");
            let change_summary = plan
                .included_changes
                .iter()
                .map(|(cid, sha)| format!("{cid}@{}", &sha[..sha.len().min(12)]))
                .collect::<Vec<_>>()
                .join(", ");
            let commit_msg = format!(
                "Merge queued changes ({change_summary})\n\nMabox-Speculation: {}\n",
                plan.speculation_id
            );
            let merge_commit = build_commit_object(
                &root_tree.oid_hex(),
                &merge_parents,
                &author,
                &author,
                &commit_msg,
            );
            let merged_oid = merge_commit.oid_hex();

            let mut pack_objects = Vec::new();
            let mut seen_oids: BTreeSet<[u8; 20]> = BTreeSet::new();
            for obj in tree_objs.into_iter().chain(std::iter::once(merge_commit)) {
                let oid = obj.oid();
                let already_indexed = self
                    .store
                    .get_git_object_index(repo_id, &oid_to_hex(&oid))
                    .map_err(CompanionError::Store)?
                    .is_some();
                if !already_indexed && seen_oids.insert(oid) {
                    pack_objects.push(obj);
                }
            }
            // Always emit a non-empty valid packfile (include root tree if all trees already existed).
            if pack_objects.is_empty() {
                pack_objects.push(root_tree);
            }
            let pack_bytes =
                build_packfile_v2(&pack_objects).map_err(CompanionError::GitGateway)?;
            let stored = GitGateway::store_and_index_pack(
                &self.store,
                &self.pack_store,
                repo_id,
                &pack_bytes,
                PackTtlCohort::LongLived,
                false,
            )
            .await
            .map_err(CompanionError::GitGateway)?;

            Ok((true, Some(merged_oid), Some(stored.pack_cas_ref), None))
        } else {
            Ok((
                false,
                None,
                None,
                Some(format!("verifier exited with {}", exec.exit_code)),
            ))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_and_plan_speculations(
        &self,
        repo_id: &str,
        default_branch: &str,
        main_oid: &str,
        main_version: u64,
        golden_template_id: &str,
        repo_changes: &[ChangeRecord],
        target_change_id: &str,
    ) -> Result<Vec<SpeculativeForkPlan>, CompanionError> {
        let mut queues = self
            .merge_queues
            .lock()
            .map_err(|_| CompanionError::BadRequest("merge queue mutex poisoned".to_owned()))?;
        let fsm = queues.entry(repo_id.to_owned()).or_insert_with(|| {
            ForgeMergeQueueFsm::new(
                repo_id,
                default_branch,
                main_oid,
                main_version,
                golden_template_id,
            )
        });
        main_oid.clone_into(&mut fsm.main_head_oid);
        fsm.main_ref_version = main_version;
        golden_template_id.clone_into(&mut fsm.golden_template_id);

        // Sync known changes into FSM in topological order (parents before children).
        let mut remaining: Vec<&ChangeRecord> = repo_changes.iter().collect();
        let mut progressed = true;
        while !remaining.is_empty() && progressed {
            progressed = false;
            let mut next_round = Vec::new();
            for rec in remaining {
                let parent_ready = rec
                    .parent_change_id
                    .as_deref()
                    .is_none_or(|pid| fsm.changes.contains_key(pid));
                if parent_ready {
                    let node = ForgeChangeNode {
                        change_id: rec.change_id.clone(),
                        repo_id: rec.repo_id.clone(),
                        parent_change_id: rec.parent_change_id.clone(),
                        head_commit_sha: rec.head_commit_sha.clone(),
                        base_commit_sha: rec.base_commit_sha.clone(),
                        conflict_state: rec.conflict_state,
                        status: rec.status,
                        freshness: VerificationFreshness::Current,
                        revision: 1,
                        review_comments: Vec::new(),
                        binding_ref: None,
                        attestation_sig: None,
                    };
                    if !fsm.changes.contains_key(&rec.change_id) {
                        fsm.register_change(node)
                            .map_err(CompanionError::MergeQueue)?;
                    }
                    progressed = true;
                } else {
                    next_round.push(rec);
                }
            }
            remaining = next_round;
        }

        if !fsm.queue.iter().any(|id| id == target_change_id) {
            fsm.enqueue(target_change_id)
                .map_err(CompanionError::MergeQueue)?;
        }
        Ok(fsm.plan_speculations())
    }

    fn record_speculation_in_fsm(
        &self,
        repo_id: &str,
        speculation_id: u64,
        passed: bool,
        candidate_oid: Option<String>,
        reason: Option<String>,
    ) -> Result<crate::merge_queue::SpeculationResolution, CompanionError> {
        let mut queues = self
            .merge_queues
            .lock()
            .map_err(|_| CompanionError::BadRequest("merge queue mutex poisoned".to_owned()))?;
        let fsm = queues
            .get_mut(repo_id)
            .ok_or_else(|| CompanionError::NotFound(format!("merge queue for {repo_id}")))?;
        fsm.record_speculation_result(speculation_id, passed, candidate_oid, reason)
            .map_err(CompanionError::MergeQueue)
    }

    fn next_cas_commit_for_repo(
        &self,
        repo_id: &str,
    ) -> Result<Option<CasCommitIntent>, CompanionError> {
        let queues = self
            .merge_queues
            .lock()
            .map_err(|_| CompanionError::BadRequest("merge queue mutex poisoned".to_owned()))?;
        Ok(queues
            .get(repo_id)
            .and_then(ForgeMergeQueueFsm::next_cas_commit))
    }

    fn finish_cas_commit_in_fsm(
        &self,
        repo_id: &str,
        change_id: &str,
        new_main_oid: &str,
        new_main_version: u64,
    ) -> Result<(), CompanionError> {
        let mut queues = self
            .merge_queues
            .lock()
            .map_err(|_| CompanionError::BadRequest("merge queue mutex poisoned".to_owned()))?;
        if let Some(fsm) = queues.get_mut(repo_id) {
            let _ = fsm
                .on_cas_commit_succeeded(change_id, new_main_oid, new_main_version, None)
                .map_err(CompanionError::MergeQueue)?;
        }
        Ok(())
    }

    fn handle_cas_conflict_in_fsm(
        &self,
        repo_id: &str,
        actual_main_oid: String,
        actual_main_version: u64,
    ) -> Result<Vec<SpeculativeForkPlan>, CompanionError> {
        let mut queues = self
            .merge_queues
            .lock()
            .map_err(|_| CompanionError::BadRequest("merge queue mutex poisoned".to_owned()))?;
        let fsm = queues
            .get_mut(repo_id)
            .ok_or_else(|| CompanionError::NotFound(format!("merge queue for {repo_id}")))?;
        Ok(fsm.on_cas_conflict(actual_main_oid, actual_main_version, None))
    }

    // ========================================================================
    // RFC-0004 Headless Agent-First Protocol Surface
    // (`Intent`, `Grant`, Cross-`Verify`, `Review`, `NeedsDecision`, `CommitGuard`)
    // ========================================================================

    /// Enforces a scoped [`Grant`] when `grant_id` is supplied or `require_grants` is enabled.
    fn enforce_grant(
        &self,
        grant_id: Option<&str>,
        scope: &str,
        required: CapabilityLevel,
        require_human: bool,
    ) -> Result<Option<Grant>, CompanionError> {
        let trimmed = grant_id.map(str::trim).filter(|s| !s.is_empty());
        let Some(gid) = trimmed else {
            if self.require_grants {
                return Err(CompanionError::Domain(DomainError::GrantEscalation(
                    format!("missing required X-Mabox-Grant token for scope {scope:?}"),
                )));
            }
            return Ok(None);
        };
        let grant = self
            .store
            .get_grant(gid)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| {
                CompanionError::Domain(DomainError::GrantEscalation(format!(
                    "unknown grant {gid:?}"
                )))
            })?;
        let now_ms = current_unix_ms();
        if require_human {
            let _ = grant
                .require_human_capability(scope, required, now_ms)
                .map_err(CompanionError::Domain)?;
        } else {
            grant
                .require_capability(scope, required, now_ms)
                .map_err(CompanionError::Domain)?;
        }
        Ok(Some(grant))
    }

    /// Unconditionally enforces an active [`Principal::Human`] [`Grant`] (fail-closed).
    fn enforce_required_human_grant(
        &self,
        grant_id: Option<&str>,
        scope: &str,
        required: CapabilityLevel,
    ) -> Result<(Grant, String), CompanionError> {
        let gid = grant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CompanionError::Domain(DomainError::GrantEscalation(format!(
                    "scope {scope:?} requires an explicit authorized Human grant (`X-Mabox-Grant` or `grant_id`)"
                )))
            })?;
        let grant = self
            .store
            .get_grant(gid)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| {
                CompanionError::Domain(DomainError::GrantEscalation(format!(
                    "unknown grant {gid:?}"
                )))
            })?;
        let subject = grant
            .require_human_capability(scope, required, current_unix_ms())
            .map_err(CompanionError::Domain)?
            .to_owned();
        Ok((grant, subject))
    }

    /// Evaluates declarative `CommitGuard` rules + open `NeedsDecision` records for
    /// `change`, persisting an open `DecisionRecord` idempotently when triggered.
    fn check_commit_guard(
        &self,
        action: CommitGuardAction,
        change: &ChangeRecord,
        binding: Option<&ChangeBinding>,
    ) -> Result<(), CompanionError> {
        let policy = self
            .store
            .get_commit_guard(&change.repo_id)
            .map_err(CompanionError::Store)?;
        let verifications = self
            .store
            .list_verifications_for_change(&change.change_id)
            .map_err(CompanionError::Store)?;
        let reviews = self
            .store
            .list_reviews_for_change(&change.change_id)
            .map_err(CompanionError::Store)?;
        let decisions = self
            .store
            .list_decisions(Some(&change.repo_id), None)
            .map_err(CompanionError::Store)?;

        match evaluate_commit_guard(
            action,
            policy.as_ref(),
            change,
            binding,
            &verifications,
            &reviews,
            &decisions,
        ) {
            Ok(()) => Ok(()),
            Err(CommitGuardViolation::ExistingOpenDecision(open)) => {
                Err(CompanionError::NeedsDecision(open))
            }
            Err(CommitGuardViolation::GuardTriggered { guard_id, reason }) => {
                let now_ms = current_unix_ms();
                let decision_id = deterministic_uuid(
                    "mabox-git-decision",
                    &format!("{}:{}:{guard_id}", change.repo_id, change.change_id),
                );
                let decision = DecisionRecord {
                    decision_id,
                    repo_id: change.repo_id.clone(),
                    change_id: Some(change.change_id.clone()),
                    intent_id: change.intent_id.clone(),
                    guard_id: Some(guard_id),
                    reason,
                    options: vec!["approve".to_owned(), "reject".to_owned()],
                    repro_checkpoint_id: binding.and_then(|b| b.verified_checkpoint_id.clone()),
                    status: DecisionStatus::Open,
                    selected_option: None,
                    resolved_by: None,
                    resolution_note: None,
                    created_at_ms: now_ms,
                    resolved_at_ms: None,
                };
                self.store
                    .upsert_decision(&decision)
                    .map_err(CompanionError::Store)?;
                Err(CompanionError::NeedsDecision(Box::new(decision)))
            }
        }
    }

    /// Issues a root Human [`Grant`] with bounded ZSP TTL (`POST /v1/grants`).
    ///
    /// # Errors
    ///
    /// Fails closed if `principal` is not Human, `ttl_ms == 0` or exceeds 24h,
    /// or `capabilities` is empty.
    pub fn issue_grant(&self, req: IssueGrantRequest) -> Result<GrantView, CompanionError> {
        if !matches!(req.principal, Principal::Human { .. }) {
            return Err(CompanionError::Domain(DomainError::GrantEscalation(
                "root grants must belong to a Human principal; derive Agent grants via /v1/grants/{id}/attenuate".to_owned(),
            )));
        }
        if req.ttl_ms == 0 || req.ttl_ms > MAX_GRANT_TTL_MS {
            return Err(CompanionError::BadRequest(format!(
                "grant ttl_ms must be in 1..={MAX_GRANT_TTL_MS}, got {}",
                req.ttl_ms
            )));
        }
        if req.capabilities.is_empty() {
            return Err(CompanionError::BadRequest(
                "grant capabilities must not be empty".to_owned(),
            ));
        }
        let now_ms = current_unix_ms();
        let seed = format!(
            "root:{:?}:{now_ms}:{}",
            req.principal,
            serde_json::to_string(&req.capabilities).unwrap_or_default()
        );
        let grant = Grant {
            grant_id: deterministic_uuid("mabox-git-grant", &seed),
            principal: req.principal,
            ceiling: req.ceiling,
            capabilities: req.capabilities,
            issued_at_ms: now_ms,
            ttl_ms: req.ttl_ms,
        };
        self.store
            .upsert_grant(&grant)
            .map_err(CompanionError::Store)?;
        Ok(GrantView::at(grant, now_ms))
    }

    /// Inspects a persisted [`Grant`] with remaining TTL and effective capabilities
    /// (`GET /v1/grants/{id}`).
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError::NotFound`] if the grant does not exist.
    pub fn get_grant_view(&self, grant_id: &str) -> Result<GrantView, CompanionError> {
        let grant = self
            .store
            .get_grant(grant_id)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| CompanionError::NotFound(format!("grant {grant_id:?} not found")))?;
        Ok(GrantView::at(grant, current_unix_ms()))
    }

    /// Derives a monotonically attenuated child [`Grant`] (`Child_Grant ⊆ Parent_Grant`,
    /// `POST /v1/grants/{id}/attenuate`), rejecting scope, ceiling, or TTL escalation
    /// and expired parents fail-closed with `403`.
    ///
    /// # Errors
    ///
    /// Returns `404` if parent is missing or `403` on expiry/escalation.
    pub fn attenuate_grant(
        &self,
        parent_grant_id: &str,
        req: AttenuateGrantRequest,
    ) -> Result<GrantView, CompanionError> {
        let parent = self
            .store
            .get_grant(parent_grant_id)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| {
                CompanionError::NotFound(format!("parent grant {parent_grant_id:?} not found"))
            })?;
        let now_ms = current_unix_ms();
        let child_id = deterministic_uuid(
            "mabox-git-grant",
            &format!("child:{parent_grant_id}:{:?}:{now_ms}", req.principal),
        );
        let child = parent
            .attenuate(
                child_id,
                req.principal,
                req.ceiling,
                req.capabilities,
                req.ttl_ms,
                now_ms,
            )
            .map_err(CompanionError::Domain)?;
        self.store
            .upsert_grant(&child)
            .map_err(CompanionError::Store)?;
        Ok(GrantView::at(child, now_ms))
    }

    /// Creates a first-class GitHub-free [`Intent`] (`POST /v1/intents`).
    ///
    /// # Errors
    ///
    /// Returns `404` if `repo_id` is not registered or `400` on invalid fields.
    pub fn create_intent(
        &self,
        req: CreateIntentRequest,
        grant_id: Option<&str>,
    ) -> Result<Intent, CompanionError> {
        let _ = self.enforce_grant(grant_id, "sandbox.exec", CapabilityLevel::Read, false)?;
        let (owner_slug, repo_slug) =
            parse_repo_slug(&req.repo_id).map_err(CompanionError::Domain)?;
        let repo_id = format!("{owner_slug}/{repo_slug}");
        if self
            .store
            .get_mirror(&repo_id)
            .map_err(CompanionError::Store)?
            .is_none()
        {
            return Err(CompanionError::NotFound(format!(
                "space/mirror {repo_id:?} not registered"
            )));
        }
        let title = req.title.trim().to_owned();
        if title.is_empty() {
            return Err(CompanionError::BadRequest(
                "intent title must not be empty".to_owned(),
            ));
        }
        let now_ms = current_unix_ms();
        let external_ref = req
            .external_ref
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("intent/{now_ms}"));
        let intent_id = deterministic_uuid(
            "mabox-git-intent",
            &format!("{repo_id}:{external_ref}:{title}:{now_ms}"),
        );
        let intent = Intent {
            intent_id,
            repo_id,
            parent_intent_id: None,
            external_ref,
            title,
            description: req.description,
            verifiers: req.verifiers,
            repro_checkpoint_id: req.repro_checkpoint_id,
            owner: req
                .owner
                .filter(|o| !o.trim().is_empty())
                .unwrap_or_else(|| "agent".to_owned()),
            budget_max_attempts: req.budget_max_attempts.unwrap_or(3).max(1),
            created_at_ms: now_ms,
        };
        self.store
            .upsert_intent(&intent)
            .map_err(CompanionError::Store)?;
        Ok(intent)
    }

    /// Lists intents optionally filtered by `repo_id` (`GET /v1/intents`).
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError::Store`] on database failure.
    pub fn list_intents(&self, repo_id: Option<&str>) -> Result<Vec<IntentView>, CompanionError> {
        let intents = self
            .store
            .list_intents(repo_id)
            .map_err(CompanionError::Store)?;
        let now_ms = current_unix_ms();
        let mut out = Vec::with_capacity(intents.len());
        for intent in intents {
            let active_claim = self
                .store
                .get_intent_claim(&intent.intent_id)
                .map_err(CompanionError::Store)?
                .filter(|c| c.is_active_at(now_ms));
            let attempt_count = self
                .store
                .list_attempts_for_intent(&intent.intent_id)
                .map_err(CompanionError::Store)?
                .len();
            out.push(IntentView {
                intent,
                active_claim,
                attempt_count,
            });
        }
        Ok(out)
    }

    /// Inspects an [`Intent`] along with its active claim, sub-intents, attempts,
    /// and open/resolved decisions (`GET /v1/intents/{id}`).
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError::NotFound`] if the intent does not exist.
    pub fn get_intent_detail(&self, intent_id: &str) -> Result<IntentDetail, CompanionError> {
        let intent = self
            .store
            .get_intent(intent_id)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| CompanionError::NotFound(format!("intent {intent_id:?} not found")))?;
        let now_ms = current_unix_ms();
        let active_claim = self
            .store
            .get_intent_claim(intent_id)
            .map_err(CompanionError::Store)?
            .filter(|c| c.is_active_at(now_ms));
        let sub_intents = self
            .store
            .list_sub_intents(intent_id)
            .map_err(CompanionError::Store)?;
        let attempts = self
            .store
            .list_attempts_for_intent(intent_id)
            .map_err(CompanionError::Store)?;
        let decisions = self
            .store
            .list_decisions(Some(&intent.repo_id), None)
            .map_err(CompanionError::Store)?
            .into_iter()
            .filter(|d| d.intent_id.as_deref() == Some(intent_id))
            .collect();
        Ok(IntentDetail {
            intent,
            active_claim,
            sub_intents,
            attempts,
            decisions,
        })
    }

    /// Claims an [`Intent`] with a bounded lease (`POST /v1/intents/{id}/claim`).
    ///
    /// # Errors
    ///
    /// Fails closed with `409 Conflict` if another claimant holds an active lease,
    /// `403` on expired/insufficient grant, or `404` if intent is missing.
    pub fn claim_intent(
        &self,
        intent_id: &str,
        req: &ClaimIntentRequest,
        header_grant_id: Option<&str>,
    ) -> Result<IntentClaim, CompanionError> {
        let effective_grant = header_grant_id.or(req.grant_id.as_deref());
        let _ = self.enforce_grant(
            effective_grant,
            "sandbox.exec",
            CapabilityLevel::StageWrite,
            false,
        )?;
        let _intent = self
            .store
            .get_intent(intent_id)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| CompanionError::NotFound(format!("intent {intent_id:?} not found")))?;
        let claimant = req.claimant.trim().to_owned();
        if claimant.is_empty() {
            return Err(CompanionError::BadRequest(
                "claimant must not be empty".to_owned(),
            ));
        }
        let now_ms = current_unix_ms();
        if let Some(existing) = self
            .store
            .get_intent_claim(intent_id)
            .map_err(CompanionError::Store)?
            && existing.is_active_at(now_ms)
            && existing.claimant != claimant
        {
            return Err(CompanionError::Conflict(format!(
                "intent {intent_id} is already claimed by {} until {}",
                existing.claimant, existing.lease_expires_at_ms
            )));
        }
        let ttl = req
            .lease_ttl_ms
            .unwrap_or(DEFAULT_INTENT_CLAIM_TTL_MS)
            .clamp(1_000, MAX_GRANT_TTL_MS);
        let claim = IntentClaim {
            intent_id: intent_id.to_owned(),
            claimant,
            grant_id: effective_grant.map(str::to_owned),
            claimed_at_ms: now_ms,
            lease_expires_at_ms: now_ms.saturating_add(ttl),
        };
        self.store
            .upsert_intent_claim(&claim)
            .map_err(CompanionError::Store)?;
        Ok(claim)
    }

    /// Delegates a child sub-intent from `parent_intent_id` carrying an attenuated
    /// child [`Grant`] (`POST /v1/intents/{id}/sub-intents`).
    ///
    /// # Errors
    ///
    /// Fails closed with `403` if parent grant is missing, expired, lacks
    /// `intent.delegate`, or child attempts capability/TTL escalation.
    pub fn create_sub_intent(
        &self,
        parent_intent_id: &str,
        req: CreateSubIntentRequest,
        header_grant_id: Option<&str>,
    ) -> Result<CreateSubIntentResponse, CompanionError> {
        let parent_intent = self
            .store
            .get_intent(parent_intent_id)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| {
                CompanionError::NotFound(format!("parent intent {parent_intent_id:?} not found"))
            })?;
        let parent_gid = header_grant_id
            .or(req.parent_grant_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CompanionError::Domain(DomainError::GrantEscalation(
                    "sub-intent delegation requires an active parent grant (`X-Mabox-Grant` or `parent_grant_id`)".to_owned(),
                ))
            })?;
        let parent_grant = self
            .store
            .get_grant(parent_gid)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| {
                CompanionError::Domain(DomainError::GrantEscalation(format!(
                    "unknown parent grant {parent_gid:?}"
                )))
            })?;
        let now_ms = current_unix_ms();
        parent_grant
            .require_capability("intent.delegate", CapabilityLevel::StageWrite, now_ms)
            .map_err(CompanionError::Domain)?;

        let title = req.title.trim().to_owned();
        if title.is_empty() {
            return Err(CompanionError::BadRequest(
                "sub-intent title must not be empty".to_owned(),
            ));
        }
        let child_grant_id = deterministic_uuid(
            "mabox-git-grant",
            &format!("sub:{parent_intent_id}:{parent_gid}:{title}:{now_ms}"),
        );
        let child_grant = parent_grant
            .attenuate(
                child_grant_id,
                req.child_principal,
                req.child_ceiling,
                req.child_capabilities,
                req.child_ttl_ms,
                now_ms,
            )
            .map_err(CompanionError::Domain)?;
        self.store
            .upsert_grant(&child_grant)
            .map_err(CompanionError::Store)?;

        let sub_id = deterministic_uuid(
            "mabox-git-intent",
            &format!("{parent_intent_id}:sub:{title}:{now_ms}"),
        );
        let sub_intent = Intent {
            intent_id: sub_id,
            repo_id: parent_intent.repo_id,
            parent_intent_id: Some(parent_intent.intent_id),
            external_ref: format!("{}/sub/{now_ms}", parent_intent.external_ref),
            title,
            description: req.description,
            verifiers: if req.verifiers.is_empty() {
                parent_intent.verifiers
            } else {
                req.verifiers
            },
            repro_checkpoint_id: req
                .repro_checkpoint_id
                .or(parent_intent.repro_checkpoint_id),
            owner: parent_intent.owner,
            budget_max_attempts: req
                .budget_max_attempts
                .unwrap_or(parent_intent.budget_max_attempts)
                .max(1),
            created_at_ms: now_ms,
        };
        self.store
            .upsert_intent(&sub_intent)
            .map_err(CompanionError::Store)?;
        Ok(CreateSubIntentResponse {
            sub_intent,
            child_grant: GrantView::at(child_grant, now_ms),
        })
    }

    /// Runs an independent cross-verification sandbox against a change's commit or
    /// checkpoint, validates `ExecutionAttestation` against
    /// `GET /v1/attestations/public-keys`, and records a [`VerificationVerdict`]
    /// (`POST /v1/changes/{id}/verify`).
    ///
    /// # Errors
    ///
    /// Fails closed on missing change/mirror, expired/insufficient grant, or API error.
    #[allow(clippy::too_many_lines)]
    pub async fn verify_change(
        &self,
        change_ref: &str,
        req: VerifyChangeRequest,
        header_grant_id: Option<&str>,
    ) -> Result<VerificationVerdict, CompanionError> {
        let effective_grant = header_grant_id.or(req.grant_id.as_deref());
        let _ = self.enforce_grant(
            effective_grant,
            "sandbox.exec",
            CapabilityLevel::StageWrite,
            false,
        )?;
        let change = self.resolve_change(change_ref)?;
        let mirror = self
            .store
            .get_mirror(&change.repo_id)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| CompanionError::NotFound(format!("mirror {}", change.repo_id)))?;
        let binding = self
            .store
            .get_latest_binding(&change.change_id)
            .map_err(CompanionError::Store)?;
        let base_template_id = binding
            .as_ref()
            .map(|b| b.base_template_id.clone())
            .or_else(|| mirror.current_main_template_id.clone())
            .ok_or_else(|| {
                CompanionError::BadRequest(format!(
                    "change {} has no base template for independent verification",
                    change.change_id
                ))
            })?;
        let resolved_cfg = self
            .resolve_mirror_config(&mirror, &change.head_commit_sha)
            .await
            .ok();
        let verify_cmd = req
            .verify_cmd
            .filter(|c| !c.trim().is_empty())
            .or_else(|| resolved_cfg.as_ref().and_then(|c| c.verify.clone()))
            .unwrap_or_else(|| "true".to_owned());
        let runtime_policy = resolved_cfg.as_ref().map_or_else(
            || crate::mabox_api::SandboxRuntimePolicy {
                min_isolation: crate::config::IsolationFloor::MicroVm,
                allow_hosts: Vec::new(),
                hide_paths: crate::config::DEFAULT_HIDDEN_PATHS
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
                secrets: BTreeMap::new(),
            },
            runtime_policy_from_config,
        );

        let now_ms = current_unix_ms();
        let verifier_agent = req
            .verifier_agent
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "independent-verifier".to_owned());
        let verdict_id = deterministic_uuid(
            "mabox-git-verdict",
            &format!("{}:{verifier_agent}:{now_ms}", change.change_id),
        );
        let sb_id = format!(
            "sb-verify-{}-{}",
            &change.change_id[..change.change_id.len().min(8)],
            &verdict_id[..8]
        );

        let mut labels = BTreeMap::new();
        labels.insert("mabox.git/repo".to_owned(), change.repo_id.clone());
        labels.insert("mabox.git/change".to_owned(), change.change_id.clone());
        labels.insert("mabox.git/role".to_owned(), "cross-verifier".to_owned());
        let _sb = self
            .mabox
            .create_sandbox(CreateSandboxRequest {
                sandbox_id: sb_id.clone(),
                template_id: base_template_id,
                harness: None,
                policy: runtime_policy,
                labels,
            })
            .await
            .map_err(CompanionError::MaboxApi)?;

        // Materialize the change's tree delta from indexed `PackStore` Range-GETs
        // into the fresh independent verifier sandbox (0 full-WAL replay, compaction-safe!).
        let mut verify_cache: BTreeMap<[u8; 20], GitObject> = BTreeMap::new();
        if let Ok(head_oid) = parse_oid_hex(&change.head_commit_sha)
            && let Some(head_tree) = GitGateway::flatten_commit_tree_indexed(
                &self.store,
                &self.pack_store,
                &change.repo_id,
                &head_oid,
                &mut verify_cache,
            )
            .await
            .map_err(CompanionError::GitGateway)?
        {
            let base_tree = match parse_oid_hex(&change.base_commit_sha) {
                Ok(oid) => GitGateway::flatten_commit_tree_indexed(
                    &self.store,
                    &self.pack_store,
                    &change.repo_id,
                    &oid,
                    &mut verify_cache,
                )
                .await
                .map_err(CompanionError::GitGateway)?
                .unwrap_or_default(),
                Err(_) => BTreeMap::new(),
            };
            for (rel_path, entry) in &head_tree {
                if base_tree.get(rel_path) != Some(entry)
                    && let Some(blob) = GitGateway::read_object_by_oid(
                        &self.store,
                        &self.pack_store,
                        &change.repo_id,
                        &entry.1,
                        &mut verify_cache,
                    )
                    .await
                    .map_err(CompanionError::GitGateway)?
                {
                    let guest_path = format!("/workspace/{rel_path}");
                    match self
                        .mabox
                        .write_sandbox_file(&sb_id, &guest_path, &blob.data)
                        .await
                    {
                        Ok(()) => {}
                        Err(err) if err.status == Some(501) => {}
                        Err(err) => return Err(CompanionError::MaboxApi(err)),
                    }
                }
            }
        }

        let exec = self
            .mabox
            .exec_command(ExecCommandRequest {
                sandbox_id: sb_id,
                command: vec!["sh".to_owned(), "-lc".to_owned(), verify_cmd.clone()],
                cwd: Some("/workspace".to_owned()),
                timeout_ms: Some(120_000),
            })
            .await
            .map_err(CompanionError::MaboxApi)?;

        let pub_keys = self
            .mabox
            .get_attestation_public_keys()
            .await
            .unwrap_or_default();
        let active_att = exec
            .attestation
            .clone()
            .or_else(|| binding.as_ref().and_then(|b| b.attestation.clone()));
        let attestation_key_verified = active_att.as_ref().is_some_and(|att| {
            if att.exit_code != 0 || att.signature_hex.trim().is_empty() {
                return false;
            }
            let Some(key) = pub_keys
                .iter()
                .find(|k| k.key_id == att.key_id && !k.public_key_hex.is_empty())
            else {
                return false;
            };
            // When the canonical `mabox_protocol::SignedExecutionAttestation` envelope
            // is present (all real `mabox-control` / `mabox-node` responses), run true
            // offline Ed25519 cryptographic signature verification fail-closed!
            if let Some(envelope) = &att.signed_envelope {
                return decode_hex_bytes(&key.public_key_hex)
                    .is_some_and(|pk| verify_signed_attestation_ed25519(envelope, &pk).is_ok());
            }
            true
        });

        let passed = exec.exit_code == 0;
        let output_summary = redact_secrets(&format!("{}\n{}", exec.stdout, exec.stderr), &[]);
        let verdict = VerificationVerdict {
            verdict_id,
            change_id: change.change_id,
            verifier_agent,
            source_checkpoint_id: binding.and_then(|b| b.verified_checkpoint_id),
            source_git_ref: req
                .source_git_ref
                .or_else(|| Some(format!("refs/changes/{change_ref}/head"))),
            verify_cmd,
            exit_code: exec.exit_code,
            passed,
            attestation_key_verified,
            attestation: active_att,
            output_summary,
            created_at_ms: now_ms,
        };
        self.store
            .insert_verification(&verdict)
            .map_err(CompanionError::Store)?;
        Ok(verdict)
    }

    /// Records a structured review / approval / critique / feedback on a change
    /// (`POST /v1/changes/{id}/review` or `/feedback`) and forwards comments &
    /// ACP takeover diffs into the change's sidecar trajectory for DPO.
    ///
    /// # Errors
    ///
    /// Fails closed on missing change, expired/insufficient grant, or store failure.
    pub fn review_change(
        &self,
        change_ref: &str,
        req: ReviewChangeRequest,
        header_grant_id: Option<&str>,
    ) -> Result<ChangeReview, CompanionError> {
        let effective_grant = header_grant_id.or(req.grant_id.as_deref());
        let _ = self.enforce_grant(
            effective_grant,
            "repo.patch",
            CapabilityLevel::StageWrite,
            false,
        )?;
        let mut change = self.resolve_change(change_ref)?;
        let now_ms = current_unix_ms();
        let reviewer = req.reviewer.trim().to_owned();
        let reviewer = if reviewer.is_empty() {
            "human".to_owned()
        } else {
            reviewer
        };
        let comment = redact_secrets(&req.comment, &[]);
        let takeover_acp_diff = req.takeover_acp_diff.map(|diff| redact_secrets(&diff, &[]));
        let review_id = deterministic_uuid(
            "mabox-git-review",
            &format!(
                "{}:{reviewer}:{}:{now_ms}",
                change.change_id,
                req.decision.as_str()
            ),
        );
        let review = ChangeReview {
            review_id,
            change_id: change.change_id.clone(),
            reviewer,
            decision: req.decision,
            comment: comment.clone(),
            takeover_acp_diff: takeover_acp_diff.clone(),
            grant_id: effective_grant.map(str::to_owned),
            created_at_ms: now_ms,
        };
        self.store
            .insert_review(&review)
            .map_err(CompanionError::Store)?;

        // Forward non-empty review comments / ACP takeover diffs to sidecar trajectory
        // when one exists (recording DPO preference signal while keeping opt-in false).
        if (!comment.trim().is_empty() || takeover_acp_diff.is_some())
            && self
                .store
                .get_latest_trajectory_for_change(&change.change_id)
                .map_err(CompanionError::Store)?
                .is_some()
        {
            let _ = self.record_human_feedback(
                &change.change_id,
                HumanFeedback {
                    review_comments: if comment.trim().is_empty() {
                        Vec::new()
                    } else {
                        vec![comment]
                    },
                    takeover_acp_diff,
                    final_merged_commit: None,
                },
            )?;
        }

        if matches!(
            req.decision,
            ReviewDecision::Reject | ReviewDecision::RequestChanges
        ) && matches!(change.status, ChangeStatus::Ready | ChangeStatus::Verifying)
        {
            change
                .transition(ChangeStatus::Draft, now_ms)
                .map_err(CompanionError::Domain)?;
            self.store
                .upsert_change(&change)
                .map_err(CompanionError::Store)?;
        }
        Ok(review)
    }

    /// Creates an explicit `NeedsDecision` escalation gate (`POST /v1/decisions`).
    ///
    /// # Errors
    ///
    /// Fails closed if `repo_id` is unregistered or `reason` is empty.
    pub fn create_decision(
        &self,
        req: CreateDecisionRequest,
    ) -> Result<DecisionRecord, CompanionError> {
        let (owner, repo) = parse_repo_slug(&req.repo_id).map_err(CompanionError::Domain)?;
        let repo_id = format!("{owner}/{repo}");
        if self
            .store
            .get_mirror(&repo_id)
            .map_err(CompanionError::Store)?
            .is_none()
        {
            return Err(CompanionError::NotFound(format!(
                "space/mirror {repo_id:?} not registered"
            )));
        }
        let reason = req.reason.trim().to_owned();
        if reason.is_empty() {
            return Err(CompanionError::BadRequest(
                "decision reason must not be empty".to_owned(),
            ));
        }
        let now_ms = current_unix_ms();
        let options = if req.options.is_empty() {
            vec!["approve".to_owned(), "reject".to_owned()]
        } else {
            req.options
        };
        let decision_id = deterministic_uuid(
            "mabox-git-decision",
            &format!(
                "{repo_id}:{}:{}:{reason}:{now_ms}",
                req.change_id.as_deref().unwrap_or("-"),
                req.intent_id.as_deref().unwrap_or("-")
            ),
        );
        let decision = DecisionRecord {
            decision_id,
            repo_id,
            change_id: req.change_id,
            intent_id: req.intent_id,
            guard_id: req.guard_id,
            reason,
            options,
            repro_checkpoint_id: req.repro_checkpoint_id,
            status: DecisionStatus::Open,
            selected_option: None,
            resolved_by: None,
            resolution_note: None,
            created_at_ms: now_ms,
            resolved_at_ms: None,
        };
        self.store
            .upsert_decision(&decision)
            .map_err(CompanionError::Store)?;
        Ok(decision)
    }

    /// Lists `NeedsDecision` records (`GET /v1/decisions`).
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError::Store`] on database failure.
    pub fn list_decisions(
        &self,
        repo_id: Option<&str>,
        status: Option<DecisionStatus>,
    ) -> Result<Vec<DecisionRecord>, CompanionError> {
        self.store
            .list_decisions(repo_id, status)
            .map_err(CompanionError::Store)
    }

    /// Fetches one `NeedsDecision` record (`GET /v1/decisions/{id}`).
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError::NotFound`] if the decision does not exist.
    pub fn get_decision(&self, decision_id: &str) -> Result<DecisionRecord, CompanionError> {
        self.store
            .get_decision(decision_id)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| CompanionError::NotFound(format!("decision {decision_id:?} not found")))
    }

    /// Resolves an open `NeedsDecision` gate (`POST /v1/decisions/{id}/resolve`).
    ///
    /// **Fail-closed**: ALWAYS requires an active [`Principal::Human`] [`Grant`]
    /// authorizing `decision.resolve` at `DirectWrite`.
    ///
    /// # Errors
    ///
    /// Returns `403` if grant is missing/expired/Agent/insufficient, `404` if decision
    /// is missing, `409` if already resolved, or `400` if `selected_option` is invalid.
    pub fn resolve_decision(
        &self,
        decision_id: &str,
        req: ResolveDecisionRequest,
        header_grant_id: Option<&str>,
    ) -> Result<DecisionRecord, CompanionError> {
        let effective_grant = header_grant_id.or(req.grant_id.as_deref());
        let (_grant, human_subject) = self.enforce_required_human_grant(
            effective_grant,
            "decision.resolve",
            CapabilityLevel::DirectWrite,
        )?;

        let mut decision = self.get_decision(decision_id)?;
        if decision.status != DecisionStatus::Open {
            return Err(CompanionError::Conflict(format!(
                "decision {decision_id} is already {}",
                decision.status.as_str()
            )));
        }
        let selected = req.selected_option.trim().to_owned();
        if selected.is_empty()
            || (!decision.options.is_empty() && !decision.options.iter().any(|o| o == &selected))
        {
            return Err(CompanionError::BadRequest(format!(
                "invalid selected_option {selected:?} (expected one of {:?})",
                decision.options
            )));
        }

        let now_ms = current_unix_ms();
        decision.status = DecisionStatus::Resolved;
        decision.selected_option = Some(selected);
        decision.resolved_by = Some(human_subject);
        decision.resolution_note = req.note;
        decision.resolved_at_ms = Some(now_ms);
        self.store
            .upsert_decision(&decision)
            .map_err(CompanionError::Store)?;
        Ok(decision)
    }

    /// Reads a repository's declarative `CommitGuard` policy
    /// (`GET /v1/repos/{owner}/{repo}/commit-guard`).
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError`] on invalid slug or store failure.
    pub fn get_commit_guard(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<CommitGuardPolicy, CompanionError> {
        let (clean_owner, clean_repo) =
            parse_repo_slug(&format!("{owner}/{repo}")).map_err(CompanionError::Domain)?;
        let repo_id = format!("{clean_owner}/{clean_repo}");
        Ok(self
            .store
            .get_commit_guard(&repo_id)
            .map_err(CompanionError::Store)?
            .unwrap_or(CommitGuardPolicy {
                repo_id,
                ..CommitGuardPolicy::default()
            }))
    }

    /// Configures a repository's declarative `CommitGuard` policy
    /// (`PUT /v1/repos/{owner}/{repo}/commit-guard`).
    ///
    /// # Errors
    ///
    /// Fails closed with `403` if a provided/required grant is not an active Human
    /// `policy.admin: DirectWrite` grant, or `404` if the Space/mirror is unregistered.
    pub fn set_commit_guard(
        &self,
        owner: &str,
        repo: &str,
        req: SetCommitGuardRequest,
        header_grant_id: Option<&str>,
    ) -> Result<CommitGuardPolicy, CompanionError> {
        let effective_grant = header_grant_id.or(req.grant_id.as_deref());
        let _ = self.enforce_grant(
            effective_grant,
            "policy.admin",
            CapabilityLevel::DirectWrite,
            true,
        )?;
        let (clean_owner, clean_repo) =
            parse_repo_slug(&format!("{owner}/{repo}")).map_err(CompanionError::Domain)?;
        let repo_id = format!("{clean_owner}/{clean_repo}");
        if self
            .store
            .get_mirror(&repo_id)
            .map_err(CompanionError::Store)?
            .is_none()
        {
            return Err(CompanionError::NotFound(format!(
                "space/mirror {repo_id:?} not registered"
            )));
        }
        let policy = CommitGuardPolicy {
            repo_id,
            require_verified_attestation: req.require_verified_attestation,
            require_cross_verify: req.require_cross_verify,
            require_human_approval: req.require_human_approval,
            protected_paths: req.protected_paths,
            require_prod_deploy_quorum: req.require_prod_deploy_quorum,
            updated_at_ms: current_unix_ms(),
        };
        self.store
            .upsert_commit_guard(&policy)
            .map_err(CompanionError::Store)?;
        Ok(policy)
    }

    // ========================================================================
    // Phase 3 — Post-Training Dataset Export (`POST /v1/datasets/export`)
    // ========================================================================

    /// Reads a repository's tenant ownership & fail-closed post-training opt-in policy
    /// (`GET /v1/repos/{owner}/{repo}/policy`).
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError`] on invalid repo slug or store failure.
    pub fn get_repo_policy(&self, owner: &str, repo: &str) -> Result<RepoPolicy, CompanionError> {
        let (clean_owner, clean_repo) =
            parse_repo_slug(&format!("{owner}/{repo}")).map_err(CompanionError::Domain)?;
        let repo_id = format!("{clean_owner}/{clean_repo}");
        Ok(self
            .store
            .get_repo_policy(&repo_id)
            .map_err(CompanionError::Store)?
            .unwrap_or(RepoPolicy {
                repo_id,
                tenant_id: self.default_tenant.clone(),
                export_for_training: false,
                updated_at_ms: 0,
            }))
    }

    /// Configures a repository's tenant ownership & fail-closed post-training opt-in
    /// policy (`PUT /v1/repos/{owner}/{repo}/policy`), unconditionally enforcing an
    /// active [`Principal::Human`] `policy.admin: DirectWrite` grant and single-tenant
    /// ownership isolation.
    ///
    /// # Errors
    ///
    /// Fails closed with `403` if the grant is missing/expired/Agent/insufficient or
    /// attempts cross-tenant reassignment, or `404` if the repository is unregistered.
    pub fn set_repo_policy_with_grant(
        &self,
        owner: &str,
        repo: &str,
        req: &SetRepoPolicyRequest,
        header_grant_id: Option<&str>,
    ) -> Result<RepoPolicy, CompanionError> {
        let effective_grant = header_grant_id.or(req.grant_id.as_deref());
        let (grant, _subject) = self.enforce_required_human_grant(
            effective_grant,
            "policy.admin",
            CapabilityLevel::DirectWrite,
        )?;
        let grant_tenant = match &grant.principal {
            Principal::Human { tenant, .. } => tenant.as_str(),
            Principal::Agent { .. } => unreachable!("enforce_required_human_grant ensures Human"),
        };

        let (clean_owner, clean_repo) =
            parse_repo_slug(&format!("{owner}/{repo}")).map_err(CompanionError::Domain)?;
        let repo_id = format!("{clean_owner}/{clean_repo}");
        if self
            .store
            .get_mirror(&repo_id)
            .map_err(CompanionError::Store)?
            .is_none()
        {
            return Err(CompanionError::NotFound(format!(
                "space/mirror {repo_id:?} not registered"
            )));
        }

        let target_tenant = req
            .tenant_id
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .unwrap_or(grant_tenant);
        if target_tenant != grant_tenant {
            return Err(CompanionError::Domain(DomainError::GrantEscalation(
                format!(
                    "cross-tenant policy update denied: grant tenant {grant_tenant:?} != requested tenant {target_tenant:?}"
                ),
            )));
        }
        if let Some(existing) = self
            .store
            .get_repo_policy(&repo_id)
            .map_err(CompanionError::Store)?
            && existing.tenant_id != grant_tenant
        {
            return Err(CompanionError::Domain(DomainError::GrantEscalation(
                format!(
                    "cross-tenant policy update denied: repo {repo_id:?} is owned by tenant {:?}, not {grant_tenant:?}",
                    existing.tenant_id
                ),
            )));
        }

        self.set_repo_policy(&repo_id, target_tenant, req.export_for_training)
    }

    /// Updates a trajectory's explicit `training_opt_in` flag (`POST /v1/trajectories/{id}/opt-in`),
    /// unconditionally enforcing an active [`Principal::Human`] `policy.admin: DirectWrite`
    /// grant matching the trajectory's owning tenant.
    ///
    /// # Errors
    ///
    /// Fails closed with `403` on missing/expired/Agent/cross-tenant grant or `404`
    /// if the trajectory does not exist.
    pub fn set_trajectory_opt_in_with_grant(
        &self,
        trace_id: &str,
        req: &SetTrajectoryOptInRequest,
        header_grant_id: Option<&str>,
    ) -> Result<TrajectoryRecord, CompanionError> {
        let effective_grant = header_grant_id.or(req.grant_id.as_deref());
        let (grant, _subject) = self.enforce_required_human_grant(
            effective_grant,
            "policy.admin",
            CapabilityLevel::DirectWrite,
        )?;
        let grant_tenant = match &grant.principal {
            Principal::Human { tenant, .. } => tenant.as_str(),
            Principal::Agent { .. } => unreachable!("enforce_required_human_grant ensures Human"),
        };

        let existing = self
            .store
            .get_trajectory(trace_id)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| {
                CompanionError::NotFound(format!("trajectory {trace_id:?} not found"))
            })?;
        let blob = self
            .cas
            .get_blob(&existing.blob_cas_ref)
            .map_err(CompanionError::Trajectory)?;
        let traj =
            ExecutableTrajectory::decode_ndjson_zstd(&blob).map_err(CompanionError::Trajectory)?;
        if traj.tenant_id != grant_tenant {
            return Err(CompanionError::Domain(DomainError::GrantEscalation(
                format!(
                    "cross-tenant trajectory opt-in denied: trace {trace_id:?} belongs to tenant {:?}, not {grant_tenant:?}",
                    traj.tenant_id
                ),
            )));
        }
        if let Some(req_tenant) = req
            .tenant_id
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            && req_tenant != grant_tenant
        {
            return Err(CompanionError::Domain(DomainError::GrantEscalation(
                format!(
                    "cross-tenant trajectory opt-in denied: grant tenant {grant_tenant:?} != requested tenant {req_tenant:?}"
                ),
            )));
        }

        self.set_trajectory_opt_in(trace_id, req.training_opt_in, Some(grant_tenant))
    }

    /// Exports verified trajectories with optional scoped [`Grant`] tenant enforcement.
    ///
    /// # Errors
    ///
    /// Fails closed with `403` on expired/insufficient/cross-tenant grant or dataset
    /// policy/secret audit violations.
    pub fn export_datasets_with_grant(
        &self,
        req: &DatasetExportRequest,
        grant_id: Option<&str>,
    ) -> Result<DatasetExportResponse, CompanionError> {
        if let Some(grant) =
            self.enforce_grant(grant_id, "policy.admin", CapabilityLevel::Read, false)?
            && let Principal::Human { ref tenant, .. } = grant.principal
            && tenant != req.tenant_id.trim()
        {
            return Err(CompanionError::DatasetExport(
                DatasetExportError::CrossTenantViolation {
                    requested_tenant: req.tenant_id.clone(),
                    record_tenant: tenant.clone(),
                    trace_id: format!("grant:{}", grant.grant_id),
                },
            ));
        }
        self.export_datasets(req)
    }

    /// Configures a repository's owning tenant and fail-closed post-training opt-in policy.
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError::Store`] on database failure.
    pub fn set_repo_policy(
        &self,
        repo_id: &str,
        tenant_id: &str,
        export_for_training: bool,
    ) -> Result<RepoPolicy, CompanionError> {
        let policy = RepoPolicy {
            repo_id: repo_id.to_owned(),
            tenant_id: tenant_id.to_owned(),
            export_for_training,
            updated_at_ms: current_unix_ms(),
        };
        self.store
            .upsert_repo_policy(&policy)
            .map_err(CompanionError::Store)?;
        Ok(policy)
    }

    /// Updates a trajectory's explicit `training_opt_in` flag in BOTH SQLite and
    /// its redacted CAS blob (so both opt-in gates stay synchronized).
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError`] if the trajectory does not exist or CAS fails.
    pub fn set_trajectory_opt_in(
        &self,
        trace_id: &str,
        opt_in: bool,
        tenant_id: Option<&str>,
    ) -> Result<TrajectoryRecord, CompanionError> {
        let mut rec = self
            .store
            .get_trajectory(trace_id)
            .map_err(CompanionError::Store)?
            .ok_or_else(|| {
                CompanionError::NotFound(format!("trajectory {trace_id:?} not found"))
            })?;
        let blob = self
            .cas
            .get_blob(&rec.blob_cas_ref)
            .map_err(CompanionError::Trajectory)?;
        let mut traj =
            ExecutableTrajectory::decode_ndjson_zstd(&blob).map_err(CompanionError::Trajectory)?;
        traj.training_opt_in = opt_in;
        if let Some(t) = tenant_id {
            t.clone_into(&mut traj.tenant_id);
        }
        let encoded = traj
            .encode_ndjson_zstd(&[])
            .map_err(CompanionError::Trajectory)?;
        rec.blob_cas_ref = self
            .cas
            .put_blob("traces", &encoded)
            .map_err(CompanionError::Trajectory)?;
        rec.training_opt_in = opt_in;
        self.store
            .upsert_trajectory(&rec)
            .map_err(CompanionError::Store)?;
        Ok(rec)
    }

    /// Exports verified trajectories in `RLVR`, `DPO`, and/or `SFT` JSONL formats,
    /// enforcing fail-closed opt-in, single-tenant isolation, and secret-redaction audit.
    ///
    /// # Errors
    ///
    /// Returns [`CompanionError::DatasetExport`] if validation, tenant isolation,
    /// or secret-redaction audit fails.
    pub fn export_datasets(
        &self,
        req: &DatasetExportRequest,
    ) -> Result<DatasetExportResponse, CompanionError> {
        export_datasets(&self.store, self.cas.as_ref(), req, current_unix_ms())
            .map_err(CompanionError::DatasetExport)
    }

    async fn collect_sandbox_distill_input(&self, sandbox_id: &str) -> DistillInput {
        const MAX_MANIFEST_BYTES: usize = 256 * 1024;
        const DIRECT_MANIFEST_CANDIDATES: &[&str] = &[
            OUTPUT_MANIFEST_PATH,
            ".wrangler/deploy/config.json",
            ".output/nitro.json",
            "wrangler.jsonc",
            "wrangler.json",
        ];
        const DIRECT_PRESENCE_CANDIDATES: &[&str] = &[".open-next/worker.js", "dist/index.html"];

        let mut input = DistillInput::default();
        let listed = self
            .mabox
            .list_dormant_upper(sandbox_id, "/workspace")
            .await
            .unwrap_or_default();

        let mut to_read: BTreeSet<String> = BTreeSet::new();
        for entry in &listed {
            let norm = entry.path.trim_matches('/').to_owned();
            if norm.is_empty() {
                continue;
            }
            input.existing_paths.insert(norm.clone());
            if entry.kind == DormantEntryKind::File
                && DIRECT_MANIFEST_CANDIDATES.contains(&norm.as_str())
            {
                to_read.insert(norm);
            }
        }

        if listed.is_empty() {
            for candidate in DIRECT_MANIFEST_CANDIDATES {
                to_read.insert((*candidate).to_owned());
            }
            for presence in DIRECT_PRESENCE_CANDIDATES {
                if self
                    .mabox
                    .read_dormant_file(sandbox_id, &format!("/workspace/{presence}"))
                    .await
                    .is_ok()
                {
                    input.existing_paths.insert((*presence).to_owned());
                }
            }
        }

        for rel in to_read {
            if let Ok(bytes) = self
                .mabox
                .read_dormant_file(sandbox_id, &format!("/workspace/{rel}"))
                .await
                && bytes.len() <= MAX_MANIFEST_BYTES
                && let Ok(text) = String::from_utf8(bytes)
            {
                input.existing_paths.insert(rel.clone());
                input.files.insert(rel, text);
            }
        }

        // If `.wrangler/deploy/config.json` points at a redirected `wrangler.json`,
        // fetch that redirected config file as well.
        if let Some(raw_redirect) = input.files.get(".wrangler/deploy/config.json")
            && let Some(redirected_rel) = extract_wrangler_redirect_target(raw_redirect)
            && !input.files.contains_key(&redirected_rel)
            && let Ok(bytes) = self
                .mabox
                .read_dormant_file(sandbox_id, &format!("/workspace/{redirected_rel}"))
                .await
            && bytes.len() <= MAX_MANIFEST_BYTES
            && let Ok(text) = String::from_utf8(bytes)
        {
            input.existing_paths.insert(redirected_rel.clone());
            input.files.insert(redirected_rel, text);
        }

        // If `.output/nitro.json` exists and listing was unavailable, probe default entry.
        if input.files.contains_key(".output/nitro.json") && listed.is_empty() {
            for nitro_path in [".output/server/index.mjs", ".output/public/index.html"] {
                if self
                    .mabox
                    .read_dormant_file(sandbox_id, &format!("/workspace/{nitro_path}"))
                    .await
                    .is_ok()
                {
                    input.existing_paths.insert(nitro_path.to_owned());
                }
            }
        }

        input
    }

    fn resolve_change(&self, change_ref: &str) -> Result<ChangeRecord, CompanionError> {
        let trimmed = change_ref.trim();
        if let Some(direct) = self
            .store
            .get_change(trimmed)
            .map_err(CompanionError::Store)?
        {
            return Ok(direct);
        }
        if let Some(pr_num) = parse_numeric_ref(trimmed)
            && let Some(by_pr) = self
                .store
                .find_change_by_pr(None, pr_num)
                .map_err(CompanionError::Store)?
        {
            return Ok(by_pr);
        }
        Err(CompanionError::NotFound(format!(
            "change {change_ref:?} not found"
        )))
    }
}

fn build_git_note(
    change_id: &str,
    binding: &ChangeBinding,
    traj: &TrajectoryRecord,
) -> MaboxGitNotePayload {
    MaboxGitNotePayload {
        version: 1,
        change_id: change_id.to_owned(),
        template_ref: binding.base_template_id.clone(),
        checkpoint_ref: binding.verified_checkpoint_id.clone(),
        preview_url: binding.preview_url.clone(),
        attestation_sig: binding.attestation_sig.clone(),
        trace_cas_ref: traj.blob_cas_ref.clone(),
        training_opt_in: traj.training_opt_in,
        agent_trace: Some(AgentTracePointer {
            version: "1.0".to_owned(),
            trace_uri: traj.blob_cas_ref.clone(),
            tool: traj.harness_ref.clone(),
        }),
        entire: Some(EntireSessionPointer {
            session_id: traj.trace_id.clone(),
            trace_uri: traj.blob_cas_ref.clone(),
        }),
    }
}

fn parse_numeric_ref(raw: &str) -> Option<u64> {
    let trimmed = raw
        .trim()
        .trim_start_matches("issue/")
        .trim_start_matches("mr/")
        .trim_start_matches("pr/")
        .trim_start_matches('#');
    trimmed.parse::<u64>().ok()
}

fn sanitize_dns(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(char::from(b.to_ascii_lowercase()));
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    let shortened = &trimmed[..trimmed.len().min(24)];
    if shortened.is_empty() {
        "app".to_owned()
    } else {
        shortened.to_owned()
    }
}

fn summarize_attempts_json(raw: &str, fallback_harness: &str) -> (usize, usize, Option<String>) {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return (1, 0, Some(fallback_harness.to_owned()));
    };
    let attempts_count = items.len();
    let mut passed_count = 0usize;
    let mut selected_harness: Option<String> = None;
    for item in &items {
        let status = item.get("status").and_then(serde_json::Value::as_str);
        let verified_bool = item
            .get("verified")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let exit_zero = item
            .get("exit_code")
            .and_then(serde_json::Value::as_i64)
            .is_some_and(|code| code == 0);
        if matches!(status, Some("selected" | "verified")) || verified_bool || exit_zero {
            passed_count += 1;
        }
        if status == Some("selected")
            && let Some(h) = item.get("harness").and_then(serde_json::Value::as_str)
        {
            selected_harness = Some(h.to_owned());
        }
    }
    if selected_harness.is_none() && !fallback_harness.is_empty() {
        selected_harness = Some(fallback_harness.to_owned());
    }
    (attempts_count, passed_count, selected_harness)
}

fn build_repo_merge_queue_view(fsm: &ForgeMergeQueueFsm) -> RepoMergeQueueView {
    let queued_changes: Vec<ForgeChangeNode> = fsm
        .queue
        .iter()
        .filter_map(|id| fsm.changes.get(id).cloned())
        .collect();

    let mut slot_labels: BTreeMap<String, String> = BTreeMap::new();
    for (idx, id) in fsm.queue.iter().enumerate() {
        slot_labels.insert(id.clone(), format!("MR{}", idx + 1));
    }

    let mut speculative_chains = Vec::with_capacity(fsm.speculations.len());
    let mut evicted_changes = Vec::new();
    for run in fsm.speculations.values() {
        let included_changes: Vec<String> = run
            .plan
            .included_changes
            .iter()
            .map(|(cid, _)| cid.clone())
            .collect();
        let chain_parts: Vec<String> = included_changes
            .iter()
            .enumerate()
            .map(|(idx, cid)| {
                slot_labels
                    .get(cid)
                    .cloned()
                    .unwrap_or_else(|| format!("MR{}", idx + 1))
            })
            .collect();
        let label = if chain_parts.is_empty() {
            fsm.default_branch.clone()
        } else {
            format!("{}+{}", fsm.default_branch, chain_parts.join("+"))
        };
        if run.phase == SpeculationPhase::Failed
            && let Some((culprit, _)) = run.plan.included_changes.last()
            && !evicted_changes.iter().any(|c| c == culprit)
        {
            evicted_changes.push(culprit.clone());
        }
        speculative_chains.push(SpeculativeChainView {
            speculation_id: run.plan.speculation_id,
            label,
            base_main_oid: run.plan.base_main_oid.clone(),
            base_main_version: run.plan.base_main_version,
            base_template_id: run.plan.base_template_id.clone(),
            included_changes,
            phase: run.phase,
            candidate_merged_oid: run.candidate_merged_oid.clone(),
            failure_reason: run.failure_reason.clone(),
        });
    }

    RepoMergeQueueView {
        repo_id: fsm.repo_id.clone(),
        default_branch: fsm.default_branch.clone(),
        main_head_oid: fsm.main_head_oid.clone(),
        main_ref_version: fsm.main_ref_version,
        golden_template_id: fsm.golden_template_id.clone(),
        max_speculative_depth: fsm.max_speculative_depth,
        queued_changes,
        speculative_chains,
        evicted_changes,
    }
}

fn classify_git_ref(ref_name: &str) -> &'static str {
    if ref_name.starts_with("refs/heads/") {
        "heads"
    } else if ref_name.starts_with("refs/changes/") {
        "changes"
    } else if ref_name.starts_with("refs/live/") {
        "live"
    } else if ref_name.starts_with("refs/notes/") {
        "notes"
    } else {
        "other"
    }
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

const DIFF_CAPTURE_SEPARATOR: &str = "__MABOX_DIFF_SEP__";

#[derive(Clone, Debug, Eq, PartialEq)]
struct ChangedFileEntry {
    status: char,
    mode: String,
    path: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct CapturedWorkspaceDiff {
    changed_files: Vec<ChangedFileEntry>,
    unified_diff: Option<String>,
}

fn shell_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

async fn build_attempt_solve_command(
    mabox: &dyn MaboxPublicApiClient,
    harness: &str,
    issue_ref: &str,
    prompt: &str,
    solve_cmd_override: Option<&str>,
) -> String {
    let env_prefix = format!(
        "export MABOX_HARNESS={} MABOX_ISSUE={} MABOX_PROMPT={}",
        shell_quote(harness),
        shell_quote(issue_ref),
        shell_quote(prompt),
    );
    if let Some(cmd) = solve_cmd_override.map(str::trim).filter(|c| !c.is_empty()) {
        return format!("{env_prefix}; {cmd}");
    }
    if let Ok(Some(argv)) = mabox.resolve_harness_command(harness).await
        && !argv.is_empty()
    {
        let joined = argv
            .iter()
            .map(|arg| shell_quote(arg))
            .collect::<Vec<_>>()
            .join(" ");
        return format!("{env_prefix}; {joined}");
    }
    format!(
        "{env_prefix}; {} --issue {}",
        shell_quote(harness),
        shell_quote(issue_ref)
    )
}

async fn capture_sandbox_git_diff(
    mabox: &dyn MaboxPublicApiClient,
    sandbox_id: &str,
    base_sha: &str,
) -> Result<CapturedWorkspaceDiff, CompanionError> {
    let base_q = shell_quote(base_sha);
    let script = format!(
        "if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then \
           BASE={base_q}; \
           if [ -n \"$BASE\" ] && git rev-parse --verify \"${{BASE}}^{{commit}}\" >/dev/null 2>&1; then \
             REF=\"$BASE\"; \
           else \
             REF=\"HEAD\"; \
           fi; \
           git diff --name-status --no-renames \"$REF\" | while IFS=\"$(printf '\\t')\" read -r st p; do \
             [ -z \"$p\" ] && continue; \
             if [ \"$st\" = \"D\" ]; then \
               printf 'D\\t000000\\t%s\\n' \"$p\"; \
             elif [ -x \"$p\" ]; then \
               printf '%s\\t100755\\t%s\\n' \"$st\" \"$p\"; \
             else \
               printf '%s\\t100644\\t%s\\n' \"$st\" \"$p\"; \
             fi; \
           done; \
           git ls-files --others --exclude-standard | while IFS= read -r f; do \
             [ -z \"$f\" ] && continue; \
             if [ -x \"$f\" ]; then \
               printf 'A\\t100755\\t%s\\n' \"$f\"; \
             else \
               printf 'A\\t100644\\t%s\\n' \"$f\"; \
             fi; \
           done; \
           printf '{DIFF_CAPTURE_SEPARATOR}\\n'; \
           git diff --no-color --no-renames \"$REF\"; \
           git ls-files --others --exclude-standard | while IFS= read -r f; do \
             [ -n \"$f\" ] && git diff --no-color --no-index -- /dev/null \"$f\" || true; \
           done; \
         fi"
    );

    let exec = mabox
        .exec_command(ExecCommandRequest {
            sandbox_id: sandbox_id.to_owned(),
            command: vec!["sh".to_owned(), "-lc".to_owned(), script],
            cwd: Some("/workspace".to_owned()),
            timeout_ms: Some(30_000),
        })
        .await
        .map_err(CompanionError::MaboxApi)?;

    Ok(parse_captured_git_diff(&exec.stdout))
}

fn parse_captured_git_diff(stdout: &str) -> CapturedWorkspaceDiff {
    let mut by_path: BTreeMap<String, ChangedFileEntry> = BTreeMap::new();
    let unified_diff: Option<String>;

    if let Some((status_section, diff_section)) = stdout.split_once(DIFF_CAPTURE_SEPARATOR) {
        for line in status_section.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.split('\t').collect();
            let (st_str, mode, path) = match parts.as_slice() {
                [st, mode, path] => (*st, *mode, *path),
                [st, path] => (*st, "100644", *path),
                _ => continue,
            };
            let Some(status) = st_str.chars().next() else {
                continue;
            };
            if !matches!(status, 'A' | 'M' | 'D' | 'T') {
                continue;
            }
            let norm_path = path.trim().trim_matches('/');
            if validate_live_rel_path(norm_path).is_err() {
                continue;
            }
            let norm_mode = if mode == "100755" {
                "100755".to_owned()
            } else {
                "100644".to_owned()
            };
            by_path.insert(
                norm_path.to_owned(),
                ChangedFileEntry {
                    status,
                    mode: norm_mode,
                    path: norm_path.to_owned(),
                },
            );
        }
        let cleaned = diff_section.trim_start_matches(['\r', '\n']);
        unified_diff = (!cleaned.trim().is_empty()).then(|| cleaned.to_owned());
    } else if stdout.contains("diff --git ") {
        for line in stdout.lines() {
            if let Some(rest) = line.strip_prefix("diff --git ")
                && let Some((_a, b)) = rest.split_once(' ')
                && let Some(rel) = b.strip_prefix("b/")
            {
                let norm = rel.trim().trim_matches('/');
                if validate_live_rel_path(norm).is_ok() {
                    by_path.insert(
                        norm.to_owned(),
                        ChangedFileEntry {
                            status: 'M',
                            mode: "100644".to_owned(),
                            path: norm.to_owned(),
                        },
                    );
                }
            }
        }
        unified_diff = Some(stdout.to_owned());
    } else {
        unified_diff = None;
    }

    CapturedWorkspaceDiff {
        changed_files: by_path.into_values().collect(),
        unified_diff,
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn materialize_attempt_commit_in_pack_store(
    store: &SqliteForgeStore,
    pack_store: &PackStore,
    mabox: &dyn MaboxPublicApiClient,
    repo_id: &str,
    sandbox_id: &str,
    attempt_id: &str,
    harness: &str,
    issue_ref: &str,
    base_sha: &str,
    changed_files: &[ChangedFileEntry],
    now_ms: u64,
) -> Result<String, CompanionError> {
    let mut obj_cache: BTreeMap<[u8; 20], GitObject> = BTreeMap::new();
    let base_tree_opt = match parse_oid_hex(base_sha) {
        Ok(base_oid) => GitGateway::flatten_commit_tree_indexed(
            store,
            pack_store,
            repo_id,
            &base_oid,
            &mut obj_cache,
        )
        .await
        .map_err(CompanionError::GitGateway)?,
        Err(_) => None,
    };
    let base_in_pack = base_tree_opt.is_some();
    let mut tree_files = base_tree_opt.unwrap_or_default();

    let mut new_blobs: Vec<(GitObject, Option<[u8; 20]>)> = Vec::new();
    let mut tree_mutated = false;
    for entry in changed_files {
        if entry.status == 'D' {
            if tree_files.remove(&entry.path).is_some() {
                tree_mutated = true;
            }
            continue;
        }
        let guest_path = format!("/workspace/{}", entry.path);
        match mabox.read_dormant_file(sandbox_id, &guest_path).await {
            Ok(bytes) => {
                let prev_blob_oid = tree_files.get(&entry.path).map(|(_, oid)| *oid);
                let blob = GitObject::blob(bytes);
                let blob_oid = blob.oid();
                tree_files.insert(entry.path.clone(), (entry.mode.clone(), blob_oid));
                new_blobs.push((blob, prev_blob_oid));
                tree_mutated = true;
            }
            Err(err) if err.status == Some(501) => {}
            Err(err) => return Err(CompanionError::MaboxApi(err)),
        }
    }

    let (root_tree, tree_objs) = build_tree_hierarchy_from_files(&tree_files);
    let mut parents = Vec::new();
    if base_sha != ZERO_OID && parse_oid_hex(base_sha).is_ok() {
        parents.push(base_sha.to_owned());
    }
    let unix_secs = now_ms / 1_000;
    let author = format!("mabox-git {harness} <agent@mabox.local> {unix_secs} +0000");
    let message = format!(
        "Attempt {attempt_id} ({harness}) for {issue_ref}\n\nMabox-Attempt: {attempt_id}\n"
    );
    let commit = build_commit_object(&root_tree.oid_hex(), &parents, &author, &author, &message);
    let commit_oid_hex = commit.oid_hex();

    // Only persist the commit pack into `PackStore` when grounded in a real
    // `PackStore` base commit or real materialized workspace blobs (never shadow a
    // GitHub-only mirror's manifests with an empty synthetic tree).
    if !base_in_pack && !tree_mutated {
        return Ok(commit_oid_hex);
    }

    let mut filtered_blobs = Vec::new();
    let mut seen_oids: BTreeSet<[u8; 20]> = BTreeSet::new();
    for (blob, prev_oid) in new_blobs {
        let oid = blob.oid();
        let already_indexed = store
            .get_git_object_index(repo_id, &oid_to_hex(&oid))
            .map_err(CompanionError::Store)?
            .is_some();
        if !already_indexed && seen_oids.insert(oid) {
            filtered_blobs.push((blob, prev_oid));
        }
    }
    let mut filtered_other = Vec::new();
    for obj in tree_objs.into_iter().chain(std::iter::once(commit)) {
        let oid = obj.oid();
        let already_indexed = store
            .get_git_object_index(repo_id, &oid_to_hex(&oid))
            .map_err(CompanionError::Store)?
            .is_some();
        if !already_indexed && seen_oids.insert(oid) {
            filtered_other.push(obj);
        }
    }
    if filtered_blobs.is_empty() && filtered_other.is_empty() {
        filtered_other.push(root_tree);
    }

    let pack_entries = GitGateway::build_path_aware_pack_entries(
        store,
        pack_store,
        repo_id,
        &filtered_blobs,
        &filtered_other,
        &mut obj_cache,
    )
    .await
    .map_err(CompanionError::GitGateway)?;
    let pack_bytes =
        build_packfile_v2_from_entries(&pack_entries).map_err(CompanionError::GitGateway)?;
    let stored = GitGateway::store_and_index_pack_with_bases(
        store,
        pack_store,
        repo_id,
        &pack_bytes,
        PackTtlCohort::Ephemeral1h,
        false,
        &mut obj_cache,
    )
    .await
    .map_err(CompanionError::GitGateway)?;

    let attempt_ref = format!("refs/mabox/attempts/{attempt_id}");
    let expected_oid = store
        .get_git_ref(repo_id, &attempt_ref)
        .map_err(CompanionError::Store)?
        .map(|r| r.oid);
    let _ = store
        .cas_update_git_ref(
            repo_id,
            &attempt_ref,
            expected_oid.as_deref(),
            &commit_oid_hex,
            &stored.pack_cas_ref,
            now_ms,
        )
        .map_err(CompanionError::Store)?;

    Ok(commit_oid_hex)
}

fn extract_wrangler_redirect_target(raw_redirect: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(raw_redirect).ok()?;
    let rel = val.get("configPath")?.as_str()?;
    let mut stack: Vec<&str> = vec![".wrangler", "deploy"];
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            other => stack.push(other),
        }
    }
    (!stack.is_empty()).then(|| stack.join("/"))
}
