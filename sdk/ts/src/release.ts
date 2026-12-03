export type NodeLifecycleState = "active" | "cordoned" | "draining" | "drained" | "retired";
export type DisruptionPolicy = "migrate_when_idle" | "wait_until_expiry" | "immediate_checkpoint";
export type RolloutStrategy = "auto" | "in_place_reattach" | "surge_and_drain";
export type RolloutPhase =
  | "schema_expand"
  | "control_plane"
  | "edge_plane"
  | "canary_worker"
  | "worker_waves"
  | "finalize";
export type RolloutStatus =
  | "running"
  | "paused"
  | "succeeded"
  | "rolling_back"
  | "rolled_back"
  | "failed";

export interface ControlVersionView {
  release_id: string;
  version: string;
  git_sha: string;
  schema_version: number;
  min_protocol_version: number;
  max_protocol_version: number;
  draining: boolean;
}

export interface NodeCapacityView {
  id: string;
  pool: string;
  capacity_cpu: number;
  capacity_memory_mib: number;
  available_cpu: number;
  available_memory_mib: number;
  active_sandboxes: number;
  schedulable: boolean;
  preempting?: boolean;
  release_id?: string;
  agent_version?: string;
  supported_compat_classes?: string[];
  lifecycle_state?: NodeLifecycleState;
  drain_reason?: string | null;
  drain_deadline_unix_ms?: number | null;
  reattach_capable?: boolean;
}

export interface VerifiedArtifactRef {
  url: string;
  sha256: string;
}

export interface ReleaseArtifacts {
  node_agent?: VerifiedArtifactRef;
  vm_shim?: VerifiedArtifactRef;
  firecracker?: VerifiedArtifactRef;
  vmlinux?: VerifiedArtifactRef;
  guest_agent?: VerifiedArtifactRef;
}

export interface ReleaseImages {
  control_server?: string;
  edge_proxy?: string;
  node_agent?: string;
  gce_worker_image?: string;
}

export interface ReleaseCompatSpec {
  compat_class_id: string;
  arch?: string;
  hypervisor?: string;
  hypervisor_version?: string;
  snapshot_abi_version?: string;
  cpu_template?: string;
  kernel_digest?: string;
  guest_protocol_version?: number;
}

export interface ReleaseManifest {
  release_id: string;
  created_unix_ms?: number;
  git_sha?: string;
  schema_version?: number;
  min_protocol_version?: number;
  max_protocol_version?: number;
  artifacts?: ReleaseArtifacts;
  images?: ReleaseImages;
  runtime_compat?: ReleaseCompatSpec;
  notes?: string;
}

export interface RolloutWave {
  name: string;
  target_percent: number;
  min_nodes?: number;
  bake_window_secs?: number;
  started_unix_ms?: number | null;
  completed_unix_ms?: number | null;
}

export interface SloGuardrails {
  max_start_restore_error_bps?: number;
  min_sample_ops?: number;
  max_unexpected_restarts?: number;
  require_golden_rebake?: boolean;
}

export interface SloEvaluationReport {
  evaluated_unix_ms: number;
  v_new_node_count: number;
  v_old_node_count: number;
  v_new_ops_total: number;
  v_new_ops_failed: number;
  v_new_error_rate_bps: number;
  v_new_unexpected_restarts: number;
  pending_golden_rebakes: number;
  failed_golden_rebakes: number;
  healthy: boolean;
  should_rollback: boolean;
  breaches?: string[];
}

export interface RolloutRecord {
  rollout_id: string;
  pool: string;
  from_release_id: string;
  target_release_id: string;
  requested_strategy: RolloutStrategy;
  effective_strategy: RolloutStrategy;
  phase: RolloutPhase;
  status: RolloutStatus;
  waves: RolloutWave[];
  current_wave_index: number;
  slo_guardrails: SloGuardrails;
  auto_promote: boolean;
  auto_rollback: boolean;
  max_surge: number;
  drain_deadline_ms: number;
  last_slo_report?: SloEvaluationReport | null;
  rollback_reason?: string | null;
  created_unix_ms: number;
  updated_unix_ms: number;
  completed_unix_ms?: number | null;
}

export interface StartRolloutOptions {
  rolloutId?: string;
  pool?: string;
  fromReleaseId?: string;
  targetReleaseId: string;
  strategy?: RolloutStrategy;
  waves?: RolloutWave[];
  bakeWindowSecs?: number;
  sloGuardrails?: SloGuardrails;
  autoPromote?: boolean;
  autoRollback?: boolean;
  maxSurge?: number;
  drainDeadlineMs?: number;
}

export interface RolloutPromoteResult {
  rollout: RolloutRecord;
  slo: SloEvaluationReport;
  auto_rolled_back: boolean;
  drained_nodes?: string[];
}

export interface RolloutRollbackResult {
  rollout: RolloutRecord;
  uncordoned_old_nodes: string[];
  cordoned_new_nodes: string[];
}
