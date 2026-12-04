export type NetworkAction = "Allow" | "Deny";
export type NetworkDirection = "Ingress" | "Egress";
export type NetworkMode = "airgapped" | "tap";

export interface NetworkRule {
  direction: NetworkDirection;
  action: NetworkAction;
  cidr: string;
  port_start: number;
  port_end: number;
  protocol: string;
}

export interface NetworkPolicy {
  default_ingress: NetworkAction;
  default_egress: NetworkAction;
  rules?: NetworkRule[];
  allowed_hosts?: string[];
  blocked_hosts?: string[];
  allow_private_ips?: boolean;
  mode?: NetworkMode;
}

export interface SecretBinding {
  env_name: string;
  placeholder?: string;
  allowed_hosts: string[];
  secret_ref: string;
}

export type MountKind = "host_path" | "memory" | "shadow" | "volume";
export type MountWriteMode = "read_write" | "read_only" | "ephemeral";

export interface MountSpec {
  name: string;
  source: string;
  mount_path: string;
  read_only: boolean;
  kind?: MountKind;
  write_mode?: MountWriteMode;
  hide_paths?: string[];
  volume_size_mib?: number;
  volume_digest?: string;
}

export interface AutopausePolicy {
  enabled: boolean;
  idle_ttl_ms: number;
  grace_period_ms: number;
}

export interface VaultRef {
  name: string;
  secret_ref: string;
  mount_path: string;
  read_only: boolean;
}

export type DisruptionPolicy = "migrate_when_idle" | "wait_until_expiry" | "immediate_checkpoint";

export interface SandboxPolicy {
  profile?: string | null;
  pool?: string;
  disk_size_mib?: number | null;
  template?: string | null;
  template_snapshot?: { source_sandbox: string; checkpoint_id: string } | null;
  template_env?: Record<string, string>;
  template_workdir?: string | null;
  template_init_path?: string | null;
  autopause?: AutopausePolicy | null;
  network?: NetworkPolicy | null;
  secrets?: SecretBinding[];
  vaults?: VaultRef[];
  mounts?: MountSpec[];
  disruption?: DisruptionPolicy;
  required_compat_class?: string | null;
}

export interface LeaseRecord {
  expires_at_unix_ms: number | null;
  hard_deadline_unix_ms: number | null;
  renewal_window_ms: number;
}

export interface CheckpointRef {
  source_sandbox: string;
  checkpoint_id: string;
}

export interface PersistedSpec {
  image_ref: string;
  vcpu_count: number;
  memory_mib: number;
  hard_ttl_ms: number | null;
  lease_ttl_ms: number | null;
  renewal_window_ms: number;
}

export type DesiredState = "Running" | "Paused" | "Stopped";
export type ObservedState = "Creating" | "Running" | "Paused" | "Stopping" | "Stopped" | "Failed";

export interface PersistedSandbox {
  tenant: string;
  sandbox: string;
  spec: PersistedSpec;
  desired: DesiredState;
  observed: ObservedState;
  runtime_generation: number;
  fence_token: number;
  assigned_node: string | null;
  checkpoint: CheckpointRef | null;
  lease: LeaseRecord;
  revision: number;
  policy: SandboxPolicy;
  last_activity_unix_ms: number;
  pending_assignment?: boolean;
}

export interface SandboxRecordView {
  tenant: string;
  sandbox: string;
  image_ref: string;
  desired: DesiredState;
  observed: ObservedState;
  runtime_generation: number;
  fence_token: number;
  assigned_node: string | null;
  checkpoint: CheckpointRef | null;
  revision: number;
  last_activity_unix_ms: number;
  lease: LeaseRecord;
  policy: SandboxPolicy;
}

export interface OperationResponseView {
  operation_id: string;
  replayed: boolean;
  sandbox: SandboxRecordView;
}

export type OperationPhase = "Pending" | "Succeeded" | "Failed";

export interface PersistedOperation {
  id: string;
  kind: string;
  tenant: string;
  sandbox: string;
  phase: OperationPhase;
  generation: number;
  fence_token: number;
  command: string | null;
  error: string | null;
}

export interface ExecRequest {
  request_id: number;
  program: string;
  args: string[];
  cwd: string | null;
  env?: Record<string, string>;
  timeout_ms?: number | null;
}

export interface PersistedExecRequest {
  operation_id: string;
  tenant: string;
  sandbox: string;
  request: ExecRequest;
}

export interface PersistedExecResult {
  operation_id: string;
  request_id: number;
  stdout: number[];
  stderr: number[];
  exit_code: number | null;
  error: string | null;
}

export interface ExecOperationView {
  operation_id: string;
  replayed: boolean;
  sandbox: SandboxRecordView;
  phase?: OperationPhase;
  error?: string | null;
  result?: PersistedExecResult | null;
}

export interface ExecStatusView {
  operation_id: string;
  phase: OperationPhase;
  error: string | null;
  result: PersistedExecResult | null;
}

export interface ExecStreamEvent {
  kind: "accepted" | "stdout" | "stderr" | "finished" | "error";
  operation_id?: string;
  data?: number[];
  exit_code?: number;
  error?: string;
}

export interface AuditEvent {
  event_id: string;
  at_unix_ms: number;
  tenant: string;
  sandbox: string;
  action: string;
  actor: string;
  operation_id: string | null;
  details: unknown;
}

export type NodeLifecycleState = "active" | "cordoned" | "draining" | "drained" | "retired";

export interface NodeCapacityView {
  id: string;
  pool: string;
  last_heartbeat_unix_ms: number;
  capacity_cpu: number;
  capacity_memory_mib: number;
  physical_cpu: number;
  physical_memory_mib: number;
  host_memory_used_pct: number;
  preempting: boolean;
  active_ingress_count: number;
  allocated_cpu: number;
  allocated_memory_mib: number;
  available_cpu: number;
  available_memory_mib: number;
  active_sandboxes: number;
  overcommitted: boolean;
  schedulable: boolean;
  cached_artifacts?: string[];
  release_id?: string;
  agent_version?: string;
  supported_compat_classes?: string[];
  lifecycle_state: NodeLifecycleState;
  drain_reason?: string | null;
  drain_deadline_unix_ms?: number | null;
  reattach_capable: boolean;
}

export interface EdgeInstanceView {
  edge_id: string;
  pool: string;
  tunnel_addr: string;
  public_addr: string;
  connected_workers: number;
  last_heartbeat_unix_ms: number;
}

export interface RuntimeProfileView {
  name: string;
  description: string;
  rootfs_ref?: string | null;
  kernel_ref?: string | null;
  default_vcpu_count: number;
  default_memory_mib: number;
  default_disk_size_mib?: number | null;
  max_vcpu_count?: number | null;
  max_memory_mib?: number | null;
  max_disk_size_mib?: number | null;
  default_hard_ttl_ms?: number | null;
  default_autopause_idle_ttl_ms?: number | null;
  track_dirty_pages: boolean;
  evict_on_pause: boolean;
  prefer_uffd: boolean;
  balloon_mib?: number | null;
  free_page_reporting: boolean;
  smt?: boolean | null;
  drive_io_engine?: "sync" | "async" | null;
  rootfs_cache_type?: "writeback" | "unsafe" | null;
  huge_pages?: "none" | "2m" | null;
  disk_bandwidth_mib_s?: number | null;
  disk_iops_limit?: number | null;
  async_volume_sync?: boolean | null;
  pin_physical_cores?: boolean | null;
  required_capabilities: string[];
}

export type TemplateStatus = "pending" | "building" | "ready" | "failed" | "deleting";

export type TemplateBuildStep =
  | { kind: "run"; cmd: string; cwd?: string; env?: Record<string, string> }
  | { kind: "env"; vars: Record<string, string> }
  | { kind: "workdir"; path: string }
  | { kind: "copy"; dest: string; content_base64: string; mode?: number }
  | { kind: "start_cmd"; args: string[]; cwd?: string }
  | { kind: "ready_cmd"; cmd: string; timeout_ms?: number };

export interface TemplateOciMetadata {
  env?: Record<string, string>;
  working_dir?: string | null;
  user?: string | null;
  entrypoint?: string[];
  cmd?: string[];
}

export interface TemplateSpec {
  base_image: string;
  steps?: TemplateBuildStep[];
  vcpu_count?: number;
  memory_mib?: number;
  disk_size_mib?: number;
  arch?: string;
  pool?: string;
  build_network_allowed_hosts?: string[];
  registry_auth_ref?: string;
  bake_snapshot?: boolean;
  profile?: string;
}

export interface TemplateRecord {
  tenant: string;
  template_id: string;
  alias?: string | null;
  version: number;
  status: TemplateStatus;
  spec: TemplateSpec;
  resolved_oci_digest?: string | null;
  rootfs_digest?: string | null;
  golden_snapshot?: CheckpointRef | null;
  init_path?: string | null;
  oci_metadata?: TemplateOciMetadata;
  cache_key?: string | null;
  assigned_builder_node?: string | null;
  build_logs?: string[];
  error?: string | null;
  created_unix_ms: number;
  updated_unix_ms: number;
}

export type CheckpointStatus = "active" | "deleting";

export interface CheckpointRecord {
  tenant: string;
  sandbox: string;
  checkpoint_id: string;
  status: CheckpointStatus;
  pool?: string;
  node_id?: string | null;
  storage_bytes?: number | null;
  compat_class_id?: string | null;
  created_unix_ms: number;
  deleted_unix_ms?: number | null;
  error?: string | null;
}

export type VolumeStatus = "available" | "attached" | "deleting";

export interface VolumeAttachment {
  sandbox: string;
  mount_path: string;
  read_only: boolean;
  ephemeral?: boolean;
  attached_unix_ms: number;
}

export interface VolumeRecord {
  tenant: string;
  volume_id: string;
  size_mib: number;
  pool?: string;
  status: VolumeStatus;
  storage_digest?: string | null;
  attachments?: VolumeAttachment[];
  created_unix_ms: number;
  updated_unix_ms: number;
  error?: string | null;
}

export type ApiKeyRole = "admin" | "tenant" | "builder" | "read_only";

export interface ApiKeyRecordView {
  key_id: string;
  tenant: string;
  role: ApiKeyRole;
  key_prefix: string;
  description: string;
  created_unix_ms: number;
  expires_at_unix_ms?: number | null;
  revoked: boolean;
}

export interface CreatedApiKeyView {
  key: ApiKeyRecordView;
  plaintext_token: string;
}

export interface TenantQuotaLimitsView {
  max_sandboxes?: number | null;
  max_disk_mib?: number | null;
  max_concurrent_builds?: number | null;
  max_storage_bytes?: number | null;
  max_egress_bytes?: number | null;
  egress_window_ms: number;
  rate_limit_rps?: number | null;
  rate_limit_burst?: number | null;
}

export interface TenantQuotaUsageView {
  active_sandboxes: number;
  allocated_disk_mib: number;
  concurrent_builds: number;
  storage_bytes: number;
  egress_bytes: number;
}

export interface TenantQuotaView {
  tenant: string;
  limits: TenantQuotaLimitsView;
  usage: TenantQuotaUsageView;
}

export interface SandboxUsage {
  tenant: string;
  sandbox: string;
  vcpu_count: number;
  memory_mib: number;
  active_seconds: number;
  active_vcpu_seconds: number;
  active_memory_gib_seconds: number;
  paused_storage_bytes: number;
  proxy_egress_bytes: number;
}

export interface TenantUsage {
  tenant: string;
  sandbox_count: number;
  active_vcpu_seconds: number;
  active_memory_gib_seconds: number;
  paused_storage_bytes: number;
  proxy_egress_bytes: number;
  sandboxes: SandboxUsage[];
}

export interface MeteringReport {
  from_unix_ms: number;
  to_unix_ms: number;
  tenants: TenantUsage[];
  total_active_vcpu_seconds: number;
  total_active_memory_gib_seconds: number;
  total_paused_storage_bytes: number;
  total_proxy_egress_bytes: number;
}

export interface ControlVersionView {
  release_id: string;
  version: string;
  schema_version: number;
  min_schema_version: number;
  max_schema_version: number;
  control_protocol_min: number;
  control_protocol_max: number;
  guest_protocol_min: number;
  guest_protocol_max: number;
  draining: boolean;
  tenant_store?: string;
  tenant_store_enabled?: boolean;
  audit_store?: string;
  audit_store_enabled?: boolean;
  require_generated_sandbox_id?: boolean;
}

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

export interface VerifiedArtifactRef {
  url: string;
  sha256: string;
}

export interface ReleaseManifest {
  release_id: string;
  created_unix_ms?: number;
  git_sha?: string;
  schema_version?: number;
  min_protocol_version?: number;
  max_protocol_version?: number;
  artifacts?: Record<string, VerifiedArtifactRef | undefined>;
  images?: Record<string, string | undefined>;
  runtime_compat?: {
    compat_class_id: string;
    arch?: string;
    hypervisor?: string;
    hypervisor_version?: string;
    snapshot_abi_version?: string;
    cpu_template?: string;
    kernel_digest?: string;
    guest_protocol_version?: number;
  } | null;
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

export interface PreviewUrlView {
  url: string;
  host: string;
  pool: string;
  port: number;
  token?: string | null;
  expires_at_unix_s: number;
}

export interface ControlState {
  version: number;
  store_revision?: number;
  sandboxes: PersistedSandbox[];
  operations: PersistedOperation[];
  nodes: unknown[];
  exec_requests?: PersistedExecRequest[];
  exec_results?: PersistedExecResult[];
  audit_events?: AuditEvent[];
  templates?: TemplateRecord[];
  checkpoints?: CheckpointRecord[];
  volumes?: VolumeRecord[];
  releases?: ReleaseManifest[];
  rollouts?: RolloutRecord[];
}
