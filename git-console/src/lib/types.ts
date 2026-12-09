export type MirrorSyncMode = "bidirectional" | "pull_only";
export type ChangeStatus = "draft" | "verifying" | "ready" | "queued" | "merged" | "abandoned";
export type ConflictState = "clean" | "conflicted";
export type AttemptStatus = "pending" | "running" | "verified" | "failed" | "selected" | "abandoned";
export type DeployMode = "auto" | "isolate" | "service";
export type PromoteMode = "isolate" | "service";
export type DatasetFormat = "rlvr" | "dpo" | "sft";
export type SpeculationPhase = "running" | "passed" | "suspect_failed" | "failed" | "cancelled";
export type IsolationTier = "isolate" | "container" | "gvisor" | "micro_vm";

export interface HealthzResponse {
  status: string;
  service: string;
  mabox_endpoint: string;
  ui_enabled?: boolean;
}

export interface MirrorView {
  repo_id: string;
  owner: string;
  repo: string;
  default_branch: string;
  sync_mode: MirrorSyncMode;
  github_repo: string;
  current_main_sha?: string | null;
  current_main_template_id?: string | null;
  main_template_id?: string | null;
  last_main_commit?: string | null;
  last_synced_at_ms: number;
  updated_at_unix_ms: number;
  created_at_ms: number;
}

export interface MirrorsListResponse {
  mirrors: MirrorView[];
}

export interface RegisterMirrorRequest {
  repo: string;
  sync_mode: MirrorSyncMode;
  default_branch?: string;
  bake_now: boolean;
}

export interface TemplateResponse {
  template_id: string;
  status: string;
  base_template_id?: string | null;
  rootfs_digest?: string | null;
  golden_snapshot_cas?: string | null;
}

export interface BakeResult {
  repo_id: string;
  commit_sha: string;
  template: TemplateResponse;
  incremental_from?: string | null;
}

export interface RegisterMirrorResponse {
  mirror: MirrorView;
  initial_bake?: BakeResult | null;
}

export interface BakeMirrorResponse {
  mirror: MirrorView;
  bake: BakeResult;
}

export interface ExecutionAttestation {
  attestation_id: string;
  key_id: string;
  algorithm: string;
  template_digest: string;
  harness_digest?: string | null;
  input_checkpoint?: string | null;
  output_checkpoint?: string | null;
  egress_hosts: string[];
  exit_code: number;
  signature_hex: string;
  issued_at_ms: number;
}

export type StagedEffect =
  | {
      kind: "git_patch";
      repo_id: string;
      base_commit_sha: string;
      head_commit_sha: string;
      patch_cas_ref?: string | null;
      files_changed?: string[];
    }
  | {
      kind: "generic";
      domain: string;
      action: string;
      payload_cas_ref: string;
    };

export interface Attempt {
  attempt_id: string;
  intent_id: string;
  parent_attempt_id?: string | null;
  grant_id: string;
  harness_ref: string;
  base_template_id: string;
  sandbox_id: string;
  head_commit_sha: string;
  checkpoint_id?: string | null;
  preview_url?: string | null;
  verifier_exit_code?: number | null;
  attestation?: ExecutionAttestation | null;
  staged_effects?: StagedEffect[];
  projected_git_ref?: string | null;
  status: AttemptStatus;
  created_at_ms: number;
  duration_ms?: number | null;
  additions?: number | null;
  deletions?: number | null;
  verifier_summary?: string | null;
}

export interface ChangeRecord {
  change_id: string;
  repo_id: string;
  parent_change_id?: string | null;
  intent_id?: string | null;
  pr_number?: number | null;
  title?: string | null;
  branch_name?: string | null;
  additions?: number | null;
  deletions?: number | null;
  files_changed_count?: number | null;
  smoke_ms?: number | null;
  verify_summary?: string | null;
  head_commit_sha: string;
  base_commit_sha: string;
  conflict_state: ConflictState;
  status: ChangeStatus;
  staged_effects?: StagedEffect[];
  updated_at_ms: number;
}

export interface ChangeBinding {
  change_id: string;
  commit_sha: string;
  base_template_id: string;
  sandbox_id?: string | null;
  harness_ref?: string | null;
  verified_checkpoint_id?: string | null;
  preview_service_id?: string | null;
  preview_revision_id?: string | null;
  preview_url?: string | null;
  attestation_sig?: string | null;
  attestation?: ExecutionAttestation | null;
  updated_at_ms: number;
}

export interface ChangeListItem extends ChangeRecord {
  binding?: ChangeBinding | null;
  bindings?: ChangeBinding[];
  preview_url?: string | null;
  attestation?: ExecutionAttestation | null;
  harness_ref?: string | null;
  attempts?: Attempt[];
}

export interface ChangesListResponse {
  changes: ChangeListItem[];
}

export interface AgentTracePointer {
  version: string;
  trace_uri: string;
  tool: string;
}

export interface EntireSessionPointer {
  session_id: string;
  trace_uri: string;
}

export interface MaboxGitNotePayload {
  version: number;
  change_id: string;
  template_ref: string;
  checkpoint_ref?: string | null;
  preview_url?: string | null;
  attestation_sig?: string | null;
  trace_cas_ref: string;
  training_opt_in: boolean;
  agent_trace?: AgentTracePointer | null;
  entire?: EntireSessionPointer | null;
}

export interface TrajectoryRecord {
  trace_id: string;
  change_id: string;
  base_template_cas: string;
  harness_ref: string;
  blob_cas_ref: string;
  attempts_summary_json: string;
  human_diff_cas_ref?: string | null;
  training_opt_in: boolean;
  created_at_ms: number;
}

export interface TrajectorySummary extends TrajectoryRecord {
  repo_id?: string | null;
  title?: string | null;
  attempts_count: number;
  passed_count: number;
  selected_harness?: string | null;
  has_human_feedback: boolean;
}

export interface TrajectoriesListResponse {
  trajectories: TrajectorySummary[];
}

export interface TrajectoryEnv {
  repo_commit: string;
  base_template_cas: string;
  harness_id_version: string;
  isolation_class: string;
}

export interface TrajectoryTurn {
  seq: number;
  role: string;
  content: string;
  timestamp_ms: number;
}

export interface ToolIoEvent {
  seq: number;
  tool: string;
  input_summary: string;
  output_summary: string;
  exit_code?: number | null;
}

export interface TrajectoryAttemptNode {
  attempt_id: string;
  parent_step_sha?: string | null;
  harness_ref: string;
  turns: TrajectoryTurn[];
  tool_io: ToolIoEvent[];
  step_commits: string[];
  verifier_exit_code?: number | null;
  verifier_passed: boolean;
  selected: boolean;
}

export interface HumanFeedback {
  review_comments?: string[];
  takeover_acp_diff?: string | null;
  final_merged_commit?: string | null;
}

export interface ExecutableTrajectory {
  schema_version: number;
  trace_id: string;
  change_id: string;
  intent_id?: string | null;
  tenant_id: string;
  env: TrajectoryEnv;
  tree: TrajectoryAttemptNode[];
  human_feedback: HumanFeedback;
  attestation?: ExecutionAttestation | null;
  training_opt_in: boolean;
  created_at_ms: number;
}

export interface TrajectoryDetail {
  record: TrajectoryRecord;
  trajectory: ExecutableTrajectory;
  git_note: MaboxGitNotePayload;
}

export interface ChangeDetail {
  change: ChangeRecord;
  binding?: ChangeBinding | null;
  bindings?: ChangeBinding[];
  attempts?: Attempt[];
  preview_url?: string | null;
  attestation?: ExecutionAttestation | null;
  patch_diff?: string | null;
  trajectory?: TrajectoryRecord | null;
  git_note?: MaboxGitNotePayload | null;
}

export interface AttachTarget {
  change_id: string;
  pr_number?: number | null;
  sandbox_id: string;
  harness?: string | null;
  checkpoint_id?: string | null;
  mabox_endpoint: string;
  stdio_ws_url: string;
  guest_cwd: string;
}

export interface DeployChangeRequest {
  prod: boolean;
  canary_pct?: number;
  mode: DeployMode;
  domain?: string;
}

export interface PromoteSandboxResponse {
  service_id: string;
  revision_id: string;
  mode: PromoteMode;
  url: string;
  traffic_weight_pct: number;
  artifact_cas_digest?: string | null;
  checkpoint_id?: string | null;
}

export interface DeployChangeResponse {
  change_id: string;
  promotion: PromoteSandboxResponse;
  distill?: {
    tier: string;
    static_assets_only: boolean;
  } | null;
}

export interface MergeChangeRequest {
  verify_cmd?: string;
}

export interface MergeChangeResponse {
  change_id: string;
  repo_id: string;
  status: ChangeStatus;
  merged_commit_sha?: string | null;
  main_ref_version: number;
  speculation_id: number;
  cas_retries: number;
  evicted_changes?: string[];
}

export interface RunIssueRequest {
  repo_id: string;
  issue_id: string;
  harnesses: string[];
  verify: boolean;
  prompt?: string;
  pr_number?: number;
  owner?: string;
}

export interface Intent {
  intent_id: string;
  repo_id: string;
  external_ref: string;
  title: string;
  description: string;
  verifiers?: string[];
  repro_checkpoint_id?: string | null;
  owner: string;
  budget_max_attempts: number;
  created_at_ms: number;
}

export interface RunIssueResponse {
  intent: Intent;
  base_template_id: string;
  attempts: Attempt[];
  selected_attempt_id?: string | null;
  change: ChangeRecord;
  binding: ChangeBinding;
  trajectory: TrajectoryRecord;
  git_note: MaboxGitNotePayload;
}

export interface ForgeChangeNode {
  change_id: string;
  repo_id: string;
  parent_change_id?: string | null;
  head_commit_sha: string;
  base_commit_sha: string;
  conflict_state: ConflictState;
  status: ChangeStatus;
  freshness: "current" | "needs_rebase_and_verify";
  revision: number;
  review_comments?: string[];
  binding_ref?: string | null;
  attestation_sig?: string | null;
}

export interface SpeculativeChainView {
  speculation_id: number;
  label: string;
  base_main_oid: string;
  base_main_version: number;
  base_template_id: string;
  included_changes: string[];
  phase: SpeculationPhase;
  candidate_merged_oid?: string | null;
  failure_reason?: string | null;
  duration_ms?: number | null;
}

export interface RepoMergeQueueView {
  repo_id: string;
  default_branch: string;
  main_head_oid: string;
  main_ref_version: number;
  golden_template_id: string;
  max_speculative_depth: number;
  queued_changes: ForgeChangeNode[];
  speculative_chains: SpeculativeChainView[];
  evicted_changes: string[];
}

export interface MergeQueueSnapshot {
  queues: RepoMergeQueueView[];
}

export interface DatasetExportRequest {
  tenant_id: string;
  formats: DatasetFormat[];
  repo_id?: string;
  trace_ids?: string[];
  since?: string;
  out_path?: string;
}

export interface DatasetExportResponse {
  tenant_id: string;
  total_scanned: number;
  exported_trajectories: number;
  skipped_opt_out: number;
  skipped_other_tenant: number;
  record_counts: Record<string, number>;
  datasets_jsonl: Record<string, string>;
  out_path?: string | null;
}

export interface RepoRefView {
  ref_name: string;
  oid: string;
  version: number;
  category: "heads" | "changes" | "live" | "notes" | "other";
  is_virtual: boolean;
}

export interface RepoRefsResponse {
  repo_id: string;
  refs: RepoRefView[];
}

export interface GitWalEntry {
  repo_id: string;
  seq: number;
  pack_cas_ref: string;
  ref_ops_json: string;
  created_at_ms: number;
}

export interface HotCacheStats {
  max_bytes: number;
  used_bytes: number;
  cached_entries: number;
  hits: number;
  misses: number;
  evictions: number;
}

export interface RepoWalResponse {
  repo_id: string;
  wal: GitWalEntry[];
  pack_cache: HotCacheStats;
}
