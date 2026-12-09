//! `mabox-git`: RFC-0003 Phase 1–3 AI-First Executable Forge, Cloud-Native Git
//! Gateway, Speculative `CoW` Merge Queue & Post-Training Flywheel Exporter.
//!
//! Strictly non-invasive upper-layer platform communicating with `mabox`
//! exclusively over its public HTTP / Edge / ACP APIs (zero core crate intrusion).

#![forbid(unsafe_code)]

pub mod baker;
pub mod config;
pub mod dataset_export;
pub mod distill;
pub mod domain;
pub mod git_gateway;
pub mod github;
pub mod live_ref;
pub mod mabox_api;
pub mod merge_queue;
pub mod pack_store;
pub mod runner;
pub mod server;
pub mod store;
pub mod trajectory;

pub use baker::{
    BakeResult, BakerError, bake_main_golden_snapshot, bake_main_golden_snapshot_from_sources,
    build_bake_template_request_with_origin, runtime_policy_from_config,
};
pub use config::{
    ConfigError, DeployConfig, DeployMode, EnvConfig, IsolationFloor, MaboxGitConfig,
    ResolvedRepoConfig, SecretSpec, SecurityConfig, ToolchainSource, TrajectoryConfig,
    parse_git_toml, resolve_repo_config_from_dir, resolve_repo_config_from_files,
};
pub use dataset_export::{
    DatasetExportError, DatasetExportRequest, DatasetExportResponse, DatasetFormat,
    detect_raw_secret, export_datasets, parse_duration_ms,
};
pub use distill::{
    DistillError, DistillInput, DistillResolution, DistillTier, OUTPUT_MANIFEST_PATH,
    OutputManifest, OutputRuntime, PromoteRoute, PromoteRouteTarget,
    translate_authoritative_manifest, translate_workspace_dir, validate_output_manifest,
};
pub use domain::{
    ATTESTATION_ALGORITHM_ED25519, ATTESTATION_SCHEMA_VERSION, Attempt, AttemptStatus,
    AttestationKeySet, AttestationKind, AttestationVerificationError, CapabilityLevel,
    ChangeBinding, ChangeRecord, ChangeReview, ChangeStatus, CommitGuardAction, CommitGuardPolicy,
    CommitGuardViolation, ConflictState, DecisionRecord, DecisionStatus, DomainError,
    ExecutionAttestation, ExecutionAttestationPayload, GitHubMirror, GitObjectIndexEntry,
    GitRefRecord, GitWalEntry, Grant, Intent, IntentClaim, MirrorSyncMode, Principal,
    ProtocolAttestationPublicKey, ReviewDecision, SignedExecutionAttestation, StagedEffect,
    TrajectoryRecord, VerificationVerdict, canonical_json_value_bytes, decode_base64_standard,
    decode_hex_bytes, deterministic_uuid, encode_base64_standard, evaluate_commit_guard,
    parse_repo_slug, sha256_hex, verify_signed_attestation_ed25519,
};
pub use git_gateway::{
    AdvertisedRef, DELTA_MAX_CHAIN_DEPTH, DELTA_MIN_BLOB_BYTES, GitGateway, GitGatewayError,
    GitObject, GitObjectKind, GitService, IndexedPackEntry, PackCompactionReport, PackOutputEntry,
    PktLine, ReceivePackCommand, ReceivePackOutcome, SmartHttpResponse, TreeEntry, ZERO_OID,
    apply_git_delta, build_commit_object, build_packfile_v2, build_packfile_v2_from_entries,
    build_tree_hierarchy_from_files, build_tree_object, decode_pack_entry_range, encode_git_delta,
    encode_info_refs_response, encode_pkt_line, extract_commit_parents, extract_commit_tree_oid,
    flatten_commit_tree, oid_to_hex, parse_and_index_packfile_v2, parse_oid_hex, parse_packfile_v2,
    parse_pkt_lines, parse_tree_entries, push_delim_pkt, push_flush_pkt, sha1_digest, sha1_hex,
    three_way_merge_trees, try_encode_blob_ref_delta, validate_git_ref_name,
};
pub use github::{
    CommitStatusPayload, GitHubApiClient, GitHubCommentReceipt, GitHubError, GitHubIssue,
    GitHubPullRequest, GitHubRepoInfo, GitHubWebhookEvent, HttpGitHubApiClient, PrEvidenceCard,
    compute_github_webhook_signature, parse_github_webhook, render_pr_evidence_comment,
    verify_github_webhook_signature,
};
pub use live_ref::{
    DEFAULT_MAX_LIVE_BLOB_BYTES, DEFAULT_MAX_LIVE_TOTAL_BYTES, LiveRefError, LiveSynthesisLimits,
    SynthesizedLiveRef, synthesize_live_ref, validate_live_entry, validate_live_rel_path,
    validate_live_symlink,
};
pub use mabox_api::{
    AttestationPublicKey, CheckpointResponse, CreateSandboxRequest, CreateTemplateRequest,
    DormantEntryKind, DormantFileEntry, ExecCommandRequest, ExecCommandResponse,
    HttpMaboxPublicApiClient, MaboxApiError, MaboxPublicApiClient, PromoteMode,
    PromoteSandboxRequest, PromoteSandboxResponse, SandboxResponse, SandboxRuntimePolicy,
    ServiceResponse, TemplateBuildStep, TemplateResponse, UpsertServiceRequest,
};
pub use merge_queue::{
    CasCommitIntent, DEFAULT_MAX_SPECULATIVE_DEPTH, ForgeChangeNode, ForgeMergeQueueFsm,
    MergeQueueError, SpeculationPhase, SpeculationResolution, SpeculativeForkPlan, SpeculativeRun,
    VerificationFreshness,
};
pub use pack_store::{
    CdnReadConfig, CdnReadThroughObjectStore, ChblPackCache, DEFAULT_HOT_CACHE_MAX_BYTES,
    FilesystemObjectStore, FrequencySketch, GIT_PACK_KEY_PREFIX, GcsObjectStore, HotCacheStats,
    HttpS3ObjectCasStore, InMemoryObjectCasStore, LocalFsObjectCasStore,
    MaboxStorageObjectCasStore, NvmeCacheDomain, ObjectCasStore, ObjectStore, OssBdpPolicy,
    OssBdpSnapshot, OssBdpTelemetry, PackCompactionDecision, PackCompactionPolicy, PackStore,
    PackStoreError, PackTtlCohort, S3ObjectStore, SharedNvmeCacheBudget, StorageError,
    StoredPackMeta, canonical_pack_key, canonical_pack_key_for_cohort, evaluate_pack_compaction,
    extract_pack_sha256, hrw_chunk_score, hrw_score, pack_cohort_from_key, rank_cache_nodes_hrw,
    validate_cas_key,
};
pub use runner::{
    AttachTarget, AttenuateGrantRequest, BakeMirrorRequest, BakeMirrorResponse, ChangeDetail,
    ChangeListItem, ClaimIntentRequest, CompanionError, CreateDecisionRequest, CreateIntentRequest,
    CreateSubIntentRequest, CreateSubIntentResponse, DeployChangeRequest, DeployChangeResponse,
    ForgeCompanion, GrantView, IntentDetail, IntentView, IssueGrantRequest, MergeChangeRequest,
    MergeChangeResponse, MergeQueueSnapshot, MirrorView, RegisterMirrorRequest,
    RegisterMirrorResponse, RepoMergeQueueView, RepoRefView, RepoRefsResponse, RepoWalResponse,
    ResolveDecisionRequest, ReviewChangeRequest, RunIssueRequest, RunIssueResponse,
    SetCommitGuardRequest, SetRepoPolicyRequest, SetTrajectoryOptInRequest, SpeculativeChainView,
    TrajectoryDetail, TrajectorySummary, VerifyChangeRequest, WebhookOutcome,
};
pub use server::{ServerOptions, detect_local_ui_dir};
pub use store::{POSTGRES_SCHEMA_SQL, RefCasOp, RepoPolicy, SqliteForgeStore, StoreError};
pub use trajectory::{
    AgentTracePointer, CasBlobStore, EntireSessionPointer, ExecutableTrajectory, HumanFeedback,
    InMemoryCasStore, LocalDirCasStore, MaboxGitNotePayload, ToolIoEvent, TrajectoryAttemptNode,
    TrajectoryEnv, TrajectoryError, TrajectoryTurn, redact_secrets,
};
