import { randomBytes } from "node:crypto";
import {
  ExecProcess,
  ExecResult,
  normalizeCommand,
  type AttestationKeySet,
  type ExecOptions,
  type ExecSignal,
  type ExecSignalResult,
  type ExecStreamEvent,
  type SignedExecutionAttestation,
} from "./exec.ts";
import {
  SandboxFS,
  type ArchiveDownloadOptions,
  type ArchiveTransferResult,
  type ArchiveUploadOptions,
  type DirectFsDriver,
  type DirEntry,
  type PathStat,
} from "./fs.ts";
import {
  Mount,
  buildPolicyWire,
  type CheckpointDurability,
  type DisruptionPolicy,
  type IsolationRequirementWire,
  type MountConfig,
  type NetworkPolicyWire,
  type RestoreMode,
  type RestoreOutcomeWire,
  type SandboxPolicyWire,
  type SecretConfig,
} from "./policy.ts";
import {
  ServicesClient,
  type PromoteSandboxOptions,
  type PromoteSandboxResultView,
} from "./services.ts";
import type {
  ControlVersionView,
  NodeCapacityView,
  ReleaseManifest,
  RolloutPromoteResult,
  RolloutRecord,
  RolloutRollbackResult,
  StartRolloutOptions,
} from "./release.ts";

export type ProfileDriveIoEngine = "sync" | "async";
export type ProfileDriveCacheType = "writeback" | "unsafe";
export type ProfileHugePages = "none" | "2m";

export interface RuntimeProfileView {
  name: string;
  description: string;
  rootfs_ref?: string;
  kernel_ref?: string;
  default_vcpu_count: number;
  default_memory_mib: number;
  default_disk_size_mib?: number;
  max_vcpu_count?: number;
  max_memory_mib?: number;
  max_disk_size_mib?: number;
  default_hard_ttl_ms?: number;
  default_autopause_idle_ttl_ms?: number;
  default_ephemeral?: boolean;
  track_dirty_pages: boolean;
  evict_on_pause: boolean;
  prefer_uffd: boolean;
  balloon_mib?: number;
  smt?: boolean;
  drive_io_engine?: ProfileDriveIoEngine;
  rootfs_cache_type?: ProfileDriveCacheType;
  huge_pages?: ProfileHugePages;
  disk_bandwidth_mib_s?: number;
  disk_iops_limit?: number;
  pin_physical_cores?: boolean;
  required_capabilities: string[];
}

export interface SandboxRecordView {
  tenant: string;
  sandbox: string;
  image_ref: string;
  desired: string;
  observed: string;
  runtime_generation: number;
  fence_token: number;
  assigned_node: string | null;
  checkpoint: { source_sandbox?: string | null; checkpoint_id: string } | null;
  revision: number;
  last_activity_unix_ms: number;
  lease: {
    expires_at_unix_ms: number;
    hard_deadline_unix_ms: number;
    renewal_window_ms: number;
  };
  policy: SandboxPolicyWire;
  restore_outcome?: RestoreOutcomeWire;
}

export interface OperationResponseView {
  operation_id: string;
  replayed: boolean;
  sandbox: SandboxRecordView;
}

export interface OperationRecordView {
  id: string;
  kind: string;
  tenant: string;
  sandbox: string;
  phase: string;
  generation: number;
  fence_token: number;
  command?: unknown;
  error?: string | null;
}

export interface SandboxListOptions {
  /** Optional tenant filter (defaults to client tenant when omitted for non-admin scopes). */
  tenant?: string;
  /** Optional observed state filter (e.g. `"running"`, `"paused"`, `"failed"`). */
  status?: string;
  /** Optional assigned worker node filter. */
  node?: string;
  /** Optional key-value metadata label filters (AND semantics). */
  labels?: Record<string, string>;
  /** Maximum records per page (`1..=500`, default `50`). */
  limit?: number;
  /** Opaque keyset pagination cursor returned by the previous page. */
  cursor?: string;
}

export interface SandboxListPage {
  sandboxes: SandboxRecordView[];
  next_cursor: string | null;
}

export interface OperationListOptions {
  /** Optional tenant filter. */
  tenant?: string;
  /** Optional sandbox ID filter. */
  sandbox?: string;
  /** Optional operation kind filter (e.g. `"create"`, `"exec"`, `"pause"`). */
  kind?: string;
  /** Optional operation phase filter (e.g. `"pending"`, `"running"`, `"succeeded"`, `"failed"`). */
  phase?: string;
  /** Maximum records per page (`1..=500`, default `50`). */
  limit?: number;
  /** Opaque keyset pagination cursor returned by the previous page. */
  cursor?: string;
}

export interface OperationListPage {
  operations: OperationRecordView[];
  next_cursor: string | null;
}

export interface AuditEventView {
  timestamp_unix_ms: number;
  tenant: string;
  sandbox: string;
  action: string;
  detail: string;
}

export type CheckpointStatus = "active" | "deleting";

export interface CheckpointRecordView {
  tenant: string;
  sandbox: string;
  checkpoint_id: string;
  status: CheckpointStatus;
  pool?: string;
  node_id?: string | null;
  storage_bytes?: number | null;
  created_unix_ms: number;
  deleted_unix_ms?: number | null;
  error?: string | null;
  attestation?: SignedExecutionAttestation | null;
}

export interface DeleteCheckpointResult {
  deleted: boolean;
  status: "deleted" | "deleting";
  checkpoint: CheckpointRecordView;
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

export interface RevokedApiKeyView {
  revoked: boolean;
  key: ApiKeyRecordView;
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

export interface DefragMigrationPlan {
  tenant: string;
  sandbox: string;
  source_node: string;
  target_node: string;
  vcpu_count: number;
  memory_mib: number;
  current_revision: number;
  current_generation: number;
  current_fence_token: number;
}

export interface DefragExecutionReport {
  planned: DefragMigrationPlan[];
  paused_operations: string[];
  restored_operations: string[];
  drained_nodes: string[];
}

export type RebalanceReason = "overcommitted" | "host_memory_pressure" | "preempting";

export interface RebalanceMigrationPlan extends DefragMigrationPlan {
  reason: RebalanceReason;
}

export interface RebalanceExecutionReport {
  planned: RebalanceMigrationPlan[];
  paused_operations: string[];
  restored_operations: string[];
  overcommitted_nodes: string[];
  preempting_nodes: string[];
}

export interface AutoscalerDecisionView {
  scale_up_count: number;
  scale_up_roles: Array<"seed" | "burst">;
  scale_down_nodes: string[];
  trigger_rebalance: boolean;
  trigger_defrag: boolean;
  reason: string;
}

export interface AutoscalerReconcileReport {
  skipped_lease_held: boolean;
  lease_holder: string | null;
  dry_run: boolean;
  decision: AutoscalerDecisionView;
  created_instances: Array<{
    name: string;
    zone: string;
    machine_type: string;
    spot: boolean;
    created_unix_ms: number;
  }>;
  deleted_instances: string[];
  rebalance_paused: number;
  rebalance_restored: number;
  defrag_paused: number;
  defrag_restored: number;
}

export interface IngressRouteView {
  tenant: string;
  sandbox: string;
  pool: string;
  observed: string;
  assigned_node: string | null;
  revision: number;
  runtime_generation: number;
  fence_token: number;
}

export interface PreviewUrlOptions {
  /** Optional path & query string (default `"/"`). */
  path?: string;
  /** Optional TTL in seconds for HMAC-signed preview tokens (10..86400, default 3600). */
  ttlSecs?: number;
  /** Optional URL scheme (`"https"`, `"http"`, `"wss"`, `"ws"`, default `"https"`). */
  scheme?: "https" | "http" | "wss" | "ws";
  /** Optional tenant override (defaults to client/sandbox tenant). */
  tenant?: string;
}

export interface PreviewUrlView {
  url: string;
  host: string;
  pool: string;
  port: number;
  token?: string | null;
  expires_at_unix_s: number;
}

export interface EdgeInstanceView {
  edge_id: string;
  pool: string;
  tunnel_addr: string;
  public_addr: string;
  connected_workers: number;
  last_heartbeat_unix_ms: number;
}

export interface AgentTokenView {
  token: string;
  sandbox: string;
  pool: string;
  scope: "agent";
  expires_at_unix_s: number;
  edges: EdgeInstanceView[];
}

export interface HarnessManifestWire {
  id: string;
  version: string;
  description?: string;
  artifacts_by_arch: Record<string, string>;
  mount_path?: string;
  bin_rel_path?: string;
  override_paths?: string[];
  env_defaults?: Record<string, string>;
  default_egress_hosts?: string[];
  secret_slots?: string[];
  acp_command?: string[];
}

/** 1-byte binary frame channel tags for `GET /_mabox/agent/{sandbox}/stdio` (ADR-020). */
export const STDIO_CHANNELS = {
  STDIN: 0x00,
  STDOUT: 0x01,
  STDERR: 0x02,
  STDIN_EOF: 0x03,
  EXIT: 0x04,
  ERROR: 0x05,
} as const;

export interface StdioUrlOptions {
  /** Required guest executable (e.g. `"codex-acp"`, `"opencode"`). */
  program: string;
  /** Optional argv arguments passed to `program`. */
  args?: string[];
  /** Optional working directory inside the guest VM. */
  cwd?: string;
  /** Optional extra environment variables passed to the guest process. */
  env?: Record<string, string>;
}

export interface PtyUrlOptions {
  /** Shell or executable to launch (default `"/bin/sh"`). */
  program?: string;
  /** Optional argv arguments passed to `program`. */
  args?: string[];
  /** Optional working directory inside the guest VM. */
  cwd?: string;
  /** Optional WebSocket frame mode (`"binary"` default, or `"text"`). */
  mode?: "binary" | "text";
}

export interface MaboxClientOptions {
  /** Base URL of `mabox-control-server` or `mabox dev` (default `MABOX_ENDPOINT` or `http://127.0.0.1:8080`). */
  endpoint?: string;
  /** Optional Bearer API token (default `MABOX_CONTROL_API_TOKEN`). */
  token?: string;
  /**
   * Optional base URL of `mabox-edge-proxy` (e.g. `https://edge-us.mabox.dev`).
   * When set, `sandbox.exec()` and `sandbox.fs.*` bypass the control-plane database
   * completely and stream directly over `Edge -> MaboxMux -> vsock:1024`.
   */
  edgeEndpoint?: string;
  /**
   * Optional bearer token for `edgeEndpoint` (`scope="agent"` token from
   * `createAgentToken()` or `MABOX_CONTROL_API_TOKEN`). Defaults to `token`.
   */
  edgeToken?: string;
  /** Default tenant namespace (default `MABOX_TENANT` or `"default"`). */
  tenant?: string;
  /** Default long-poll wait window in milliseconds (default `15_000`). */
  defaultWaitMs?: number;
}

export interface SandboxCreateOptions extends MaboxClientOptions {
  /** Optional explicit sandbox ID; auto-generated if omitted. */
  sandboxId?: string;
  /** Optional target worker node ID; auto-selected from healthy registered nodes if omitted. */
  nodeId?: string;
  /** Dynamic OCI template ID or alias (resolves `cas://` rootfs & Golden Snapshot while keeping runtime `policy` isolated). */
  template?: string;
  /** Rootfs artifact path (default `"/rootfs.ext4"`). */
  imageRef?: string;
  /** Workload trimming profile name (e.g. `"micro-tool"`, `"coding-agent"`, `"browser-agent"`). */
  profile?: string;
  /** Pluggable versioned harness reference (`id`, `id@version`, `cas://...`, or `oci://...`, ADR-020). */
  harness?: string;
  /** Cloud-agnostic worker pool isolation name (e.g. `"gcp-us"`, `"hetzner-eu"`, default `"default"`). */
  pool?: string;
  vcpuCount?: number;
  memoryMib?: number;
  /** Requested per-sandbox writable rootfs size in MiB (`64..=1_048_576`). */
  diskSizeMib?: number;
  /** Marks this sandbox as ephemeral/local-only (zero remote checkpoint PUTs, autoscaler rebalance/defrag opt-out). */
  ephemeral?: boolean;
  /** Checkpoint durability policy (`"remote"` default or `"local_only"`). */
  checkpointDurability?: CheckpointDurability;
  /** Planned release-drain disruption policy. */
  disruption?: DisruptionPolicy;
  /** Optional CHBL sticky placement affinity key (e.g. RL task_id / rollout group). */
  affinityKey?: string;
  hardTtlMs?: number;
  leaseTtlMs?: number;
  renewalWindowMs?: number;
  autopause?: { enabled: boolean; idleTtlMs: number; gracePeriodMs?: number };
  network?: NetworkPolicyWire;
  /** Gondolin-style placeholder secret bindings (real values stay on the worker proxy). */
  secrets?: Record<string, SecretConfig>;
  /** Gondolin-style declarative mounts (`Mount.memory()`, `Mount.readonly(...)`, `Mount.shadow(...)`). */
  mounts?: Record<string, MountConfig>;
  /** Key-value metadata labels attached to the sandbox policy (max 32 entries). */
  labels?: Record<string, string>;
  /** Declarative ADR-014 isolation contract (`isolate` / `container` / `user_kernel` / `micro_vm`). */
  isolation?: IsolationRequirementWire;
  /** Optional sub-core CPU quota in millicores (e.g. `250` = 0.25 vCPU). */
  cpuMillicores?: number;
  /** Optional exclusive NVIDIA GPU count (`gVisor --nvproxy` or trusted container). */
  gpuCount?: number;
  /** Materialize zero-compute `Dormant` rootfs storage without booting a VM until first exec/port access. */
  lazyCompute?: boolean;
  /** Idle timeout in milliseconds before demoting to `Dormant` (when no background processes exist). */
  dormantIdleMs?: number;
  /** Maximum time to wait for VM boot / golden clone to become `Running` (default 30_000 ms). */
  readyTimeoutMs?: number;
  /**
   * When true (with `nodeId` omitted or `"auto"`), durably queue the sandbox on
   * 0-node / full-capacity clusters (`202 Accepted`) and wait for an autoscaled
   * worker to register and auto-claim it.
   */
  queueIfUnavailable?: boolean;
}

export interface RestoreOptions {
  /** Optional target worker node ID or `"auto"` for scheduler placement. */
  nodeId?: string;
  /** Checkpoint restore mode: `"memory"` (strict default), `"disk"`, or `"auto"`. */
  restoreMode?: RestoreMode;
  /** Optional resized vCPU count (requires `restoreMode: "disk"` or `"auto"`). */
  vcpuCount?: number;
  /** Optional resized guest memory in MiB (requires `restoreMode: "disk"` or `"auto"`). */
  memoryMib?: number;
  /** Optional resized writable rootfs target capacity in MiB. */
  diskSizeMib?: number;
  /** Optional replacement policy applied during restore (e.g. upgrading `harness` under `restoreMode: "disk"`). */
  policyOverride?: SandboxPolicyWire;
  timeoutMs?: number;
}

export interface ForkOptions {
  /** Optional explicit child sandbox ID; auto-generated if omitted. */
  sandboxId?: string;
  /** Optional explicit historical checkpoint ID to fork from (omit on a Running sandbox for 1-step live fork). */
  checkpointId?: string;
  /** Explicitly toggle 1-step live fork on a Running sandbox (defaults to true when `checkpointId` is omitted). */
  live?: boolean;
  /** Optional target worker node ID (or `"auto"`); defaults to the parent's assigned node. */
  nodeId?: string;
  /** Optional child tenant; defaults to parent tenant. */
  tenant?: string;
  /** Checkpoint restore mode: `"memory"` (strict default), `"disk"`, or `"auto"`. */
  restoreMode?: RestoreMode;
  /** Optional resized vCPU count (requires `restoreMode: "disk"` or `"auto"`). */
  vcpuCount?: number;
  /** Optional resized guest memory in MiB (requires `restoreMode: "disk"` or `"auto"`). */
  memoryMib?: number;
  /** Optional resized writable rootfs target capacity in MiB. */
  diskSizeMib?: number;
  /** Optional policy override decoupled from parent sandbox (e.g. fresh egress allowlists, secrets, or mounts). */
  policyOverride?: {
    profile?: string;
    pool?: string;
    ephemeral?: boolean;
    checkpointDurability?: CheckpointDurability;
    restoreMode?: RestoreMode;
    disruption?: DisruptionPolicy;
    network?: NetworkPolicyWire;
    secrets?: Record<string, SecretConfig>;
    mounts?: Record<string, MountConfig>;
    autopause?: { enabled: boolean; idleTtlMs: number; gracePeriodMs?: number };
  };
  /** Maximum time to wait for forked child to become `Running` (default 30_000 ms). */
  readyTimeoutMs?: number;
}

export interface AgentToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  execute: (input: Record<string, unknown>) => Promise<unknown>;
}

function randomId(prefix: string): string {
  return `${prefix}-${randomBytes(6).toString("hex")}`;
}

export class MaboxApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(`mabox API (${status}): ${message}`);
    this.name = "MaboxApiError";
    this.status = status;
  }
}

/** Low-level HTTP client for `mabox-control-server`. */
export class MaboxClient {
  readonly endpoint: string;
  readonly token?: string;
  readonly edgeEndpoint?: string;
  readonly edgeToken?: string;
  readonly tenant: string;
  readonly defaultWaitMs: number;
  readonly services: ServicesClient;

  constructor(options: MaboxClientOptions = {}) {
    const rawEndpoint =
      options.endpoint ?? process.env.MABOX_ENDPOINT ?? "http://127.0.0.1:8080";
    this.endpoint = rawEndpoint.replace(/\/+$/, "");
    this.token = options.token ?? process.env.MABOX_CONTROL_API_TOKEN;
    this.edgeEndpoint = options.edgeEndpoint?.replace(/\/+$/, "");
    this.edgeToken = options.edgeToken ?? this.token;
    this.tenant = options.tenant ?? process.env.MABOX_TENANT ?? "default";
    this.defaultWaitMs = options.defaultWaitMs ?? 15_000;
    this.services = new ServicesClient(this);
  }

  #edgeHeaders(extra?: Record<string, string>): Record<string, string> {
    const headers: Record<string, string> = {
      "content-type": "application/json",
      ...extra,
    };
    if (this.edgeToken) {
      headers.authorization = `Bearer ${this.edgeToken}`;
    }
    return headers;
  }

  async edgeRequest<T>(method: "GET" | "POST", path: string, body?: unknown): Promise<T> {
    if (!this.edgeEndpoint) {
      throw new Error("edgeEndpoint is not configured on MaboxClient");
    }
    const response = await fetch(`${this.edgeEndpoint}${path}`, {
      method,
      headers: this.#edgeHeaders(),
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = { error: text };
      }
    }
    if (!response.ok) {
      const msg =
        parsed && typeof parsed === "object" && "error" in parsed
          ? String((parsed as { error: unknown }).error)
          : text || response.statusText;
      throw new MaboxApiError(response.status, msg);
    }
    return parsed as T;
  }

  async edgeRequestBytes(
    method: "GET" | "PUT" | "POST",
    path: string,
    options?: { body?: Uint8Array; contentType?: string; accept?: string },
  ): Promise<Uint8Array> {
    if (!this.edgeEndpoint) {
      throw new Error("edgeEndpoint is not configured on MaboxClient");
    }
    const headers: Record<string, string> = {};
    if (options?.contentType) {
      headers["content-type"] = options.contentType;
    }
    if (options?.accept) {
      headers.accept = options.accept;
    }
    if (this.edgeToken) {
      headers.authorization = `Bearer ${this.edgeToken}`;
    }
    const response = await fetch(`${this.edgeEndpoint}${path}`, {
      method,
      headers,
      ...(options?.body !== undefined
        ? { body: Buffer.from(options.body.buffer, options.body.byteOffset, options.body.byteLength) }
        : {}),
    });
    if (!response.ok) {
      const text = await response.text();
      let msg = text || response.statusText;
      try {
        const parsed = JSON.parse(text) as { error?: unknown };
        if (parsed && typeof parsed === "object" && "error" in parsed) {
          msg = String(parsed.error);
        }
      } catch {
        // Keep raw response text.
      }
      throw new MaboxApiError(response.status, msg);
    }
    return new Uint8Array(await response.arrayBuffer());
  }

  async edgePutBytesJson<T>(
    path: string,
    body: Uint8Array,
    contentType = "application/octet-stream",
  ): Promise<T> {
    const raw = await this.edgeRequestBytes("PUT", path, {
      body,
      contentType,
      accept: "application/json",
    });
    const text = new TextDecoder().decode(raw);
    return (text.length > 0 ? JSON.parse(text) : {}) as T;
  }

  async *streamEdgeNdjson<T>(path: string, body: unknown): AsyncIterable<T> {
    if (!this.edgeEndpoint) {
      throw new Error("edgeEndpoint is not configured on MaboxClient");
    }
    const response = await fetch(`${this.edgeEndpoint}${path}`, {
      method: "POST",
      headers: this.#edgeHeaders({ accept: "application/x-ndjson" }),
      body: JSON.stringify(body),
    });
    if (!response.ok || !response.body) {
      throw new MaboxApiError(response.status, await response.text());
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let carry = "";
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        carry += decoder.decode(value, { stream: true });
        const lines = carry.split(/\r?\n/);
        carry = lines.pop() ?? "";
        for (const line of lines) {
          const trimmed = line.trim();
          if (trimmed.length > 0) {
            yield JSON.parse(trimmed) as T;
          }
        }
      }
      carry += decoder.decode();
      if (carry.trim().length > 0) {
        yield JSON.parse(carry.trim()) as T;
      }
    } finally {
      reader.releaseLock();
    }
  }

  #headers(extra?: Record<string, string>): Record<string, string> {
    const headers: Record<string, string> = {
      "content-type": "application/json",
      ...extra,
    };
    if (this.token) {
      headers.authorization = `Bearer ${this.token}`;
    }
    return headers;
  }

  async request<T>(method: "GET" | "POST" | "DELETE", path: string, body?: unknown): Promise<T> {
    const response = await fetch(`${this.endpoint}${path}`, {
      method,
      headers: this.#headers(),
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = { error: text };
      }
    }
    if (!response.ok) {
      const msg =
        parsed && typeof parsed === "object" && "error" in parsed
          ? String((parsed as { error: unknown }).error)
          : response.statusText;
      throw new MaboxApiError(response.status, msg);
    }
    return parsed as T;
  }

  async requestBytes(
    method: "GET" | "PUT" | "POST",
    path: string,
    options?: { body?: Uint8Array; contentType?: string; accept?: string },
  ): Promise<Uint8Array> {
    const headers: Record<string, string> = {};
    if (options?.contentType) {
      headers["content-type"] = options.contentType;
    }
    if (options?.accept) {
      headers.accept = options.accept;
    }
    if (this.token) {
      headers.authorization = `Bearer ${this.token}`;
    }
    const response = await fetch(`${this.endpoint}${path}`, {
      method,
      headers,
      ...(options?.body !== undefined
        ? { body: Buffer.from(options.body.buffer, options.body.byteOffset, options.body.byteLength) }
        : {}),
    });
    if (!response.ok) {
      const text = await response.text();
      let msg = text || response.statusText;
      try {
        const parsed = JSON.parse(text) as { error?: unknown };
        if (parsed && typeof parsed === "object" && "error" in parsed) {
          msg = String(parsed.error);
        }
      } catch {
        // Keep raw response text.
      }
      throw new MaboxApiError(response.status, msg);
    }
    return new Uint8Array(await response.arrayBuffer());
  }

  async putBytesJson<T>(
    path: string,
    body: Uint8Array,
    contentType = "application/octet-stream",
  ): Promise<T> {
    const raw = await this.requestBytes("PUT", path, {
      body,
      contentType,
      accept: "application/json",
    });
    const text = new TextDecoder().decode(raw);
    return (text.length > 0 ? JSON.parse(text) : {}) as T;
  }

  /** Delivers a POSIX signal (`SIGTERM`, `SIGINT`, `SIGKILL`, etc.) to an active exec operation. */
  async signalExec(
    operationId: string,
    signal: ExecSignal = "SIGTERM",
    options?: { waitMs?: number },
  ): Promise<ExecSignalResult> {
    return this.request<ExecSignalResult>(
      "POST",
      `/v1/exec/${encodeURIComponent(operationId)}/signal`,
      {
        signal,
        ...(options?.waitMs !== undefined ? { wait_ms: options.waitMs } : {}),
      },
    );
  }

  async *streamNdjson<T>(path: string): AsyncIterable<T> {
    const response = await fetch(`${this.endpoint}${path}`, {
      method: "GET",
      headers: this.#headers({ accept: "application/x-ndjson" }),
    });
    if (response.status === 404 || response.status === 405) {
      throw new Error("stream_unavailable");
    }
    if (!response.ok || !response.body) {
      throw new MaboxApiError(response.status, await response.text());
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let carry = "";
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        carry += decoder.decode(value, { stream: true });
        const lines = carry.split(/\r?\n/);
        carry = lines.pop() ?? "";
        for (const line of lines) {
          const trimmed = line.trim();
          if (trimmed.length > 0) {
            yield JSON.parse(trimmed) as T;
          }
        }
      }
      carry += decoder.decode();
      if (carry.trim().length > 0) {
        yield JSON.parse(carry.trim()) as T;
      }
    } finally {
      reader.releaseLock();
    }
  }

  async listProfiles(): Promise<RuntimeProfileView[]> {
    const res = await this.request<{ profiles: RuntimeProfileView[] }>("GET", "/v1/profiles");
    return res.profiles;
  }

  /** Lists all registered pluggable harness manifests (`GET /v1/harnesses`, ADR-020). */
  async listHarnesses(): Promise<HarnessManifestWire[]> {
    const res = await this.request<{ harnesses: HarnessManifestWire[] }>("GET", "/v1/harnesses");
    return res.harnesses;
  }

  /** Fetches one harness manifest by `id` (latest semver) or exact `id@version` (`GET /v1/harnesses/:ref`). */
  async getHarness(idOrRef: string): Promise<HarnessManifestWire> {
    const res = await this.request<{ harness: HarnessManifestWire }>(
      "GET",
      `/v1/harnesses/${encodeURIComponent(idOrRef)}`,
    );
    return res.harness;
  }

  /** Registers or updates a harness manifest (`POST /v1/harnesses`, Admin-only). */
  async registerHarness(manifest: HarnessManifestWire): Promise<HarnessManifestWire> {
    const res = await this.request<{ harness: HarnessManifestWire }>("POST", "/v1/harnesses", manifest);
    return res.harness;
  }

  /** Deletes a harness manifest by `id@version` or all versions of `id` (`DELETE /v1/harnesses/:ref`, Admin-only). */
  async deleteHarness(idOrRef: string): Promise<{ removed: number }> {
    return this.request<{ removed: number }>(
      "DELETE",
      `/v1/harnesses/${encodeURIComponent(idOrRef)}`,
    );
  }

  /**
   * Lists sandboxes with keyset cursor pagination and tenant/status/node/label filtering
   * (`GET /v1/sandboxes`).
   */
  async listSandboxes(options?: SandboxListOptions): Promise<SandboxListPage> {
    const params = new URLSearchParams();
    if (options?.tenant !== undefined) {
      params.set("tenant", options.tenant);
    }
    if (options?.status !== undefined) {
      params.set("status", options.status);
    }
    if (options?.node !== undefined) {
      params.set("node", options.node);
    }
    if (options?.labels) {
      for (const [k, v] of Object.entries(options.labels)) {
        params.append("label", `${k}=${v}`);
      }
    }
    if (options?.limit !== undefined) {
      params.set("limit", String(options.limit));
    }
    if (options?.cursor !== undefined) {
      params.set("cursor", options.cursor);
    }
    const qs = params.toString();
    const path = qs.length > 0 ? `/v1/sandboxes?${qs}` : "/v1/sandboxes";
    return this.request<SandboxListPage>("GET", path);
  }

  /**
   * Lists durable operations with keyset cursor pagination and tenant/sandbox/kind/phase filtering
   * (`GET /v1/operations`).
   */
  async listOperations(options?: OperationListOptions): Promise<OperationListPage> {
    const params = new URLSearchParams();
    if (options?.tenant !== undefined) {
      params.set("tenant", options.tenant);
    }
    if (options?.sandbox !== undefined) {
      params.set("sandbox", options.sandbox);
    }
    if (options?.kind !== undefined) {
      params.set("kind", options.kind);
    }
    if (options?.phase !== undefined) {
      params.set("phase", options.phase);
    }
    if (options?.limit !== undefined) {
      params.set("limit", String(options.limit));
    }
    if (options?.cursor !== undefined) {
      params.set("cursor", options.cursor);
    }
    const qs = params.toString();
    const path = qs.length > 0 ? `/v1/operations?${qs}` : "/v1/operations";
    return this.request<OperationListPage>("GET", path);
  }

  async selectHealthyNode(vcpuCount = 1, memoryMib = 256): Promise<string> {
    try {
      const res = await this.request<{
        nodes?: Array<{
          id: string;
          available_cpu: number;
          available_memory_mib: number;
          schedulable: boolean;
        }>;
      }>("GET", "/v1/nodes");
      const candidates = (res.nodes ?? [])
        .filter(
          (node) =>
            node.schedulable &&
            node.available_cpu >= vcpuCount &&
            node.available_memory_mib >= memoryMib,
        )
        .sort(
          (a, b) =>
            b.available_memory_mib - a.available_memory_mib ||
            b.available_cpu - a.available_cpu ||
            a.id.localeCompare(b.id),
        );
      if (candidates[0]?.id) {
        return candidates[0].id;
      }
      if ((res.nodes?.length ?? 0) > 0) {
        throw new Error(
          `no schedulable mabox worker node has headroom for ${vcpuCount} vCPU / ${memoryMib} MiB`,
        );
      }
    } catch (error) {
      if (error instanceof MaboxApiError && error.status !== 404 && error.status !== 405) {
        throw error;
      }
      if (!(error instanceof MaboxApiError)) {
        throw error;
      }
    }
    const state = await this.request<{
      nodes?:
        | Array<{ id?: string; node_id?: string }>
        | Record<string, { id?: string; node_id?: string }>;
    }>("GET", "/v1/state");
    if (Array.isArray(state.nodes)) {
      const first = state.nodes.find((node) => node.id || node.node_id);
      const id = first?.id ?? first?.node_id;
      if (id) {
        return id;
      }
    } else if (state.nodes) {
      const first = Object.keys(state.nodes)[0];
      if (first) {
        return first;
      }
    }
    throw new Error("no registered mabox worker nodes available in /v1/state");
  }

  async command<T = OperationResponseView>(payload: Record<string, unknown>): Promise<T> {
    return this.request<T>("POST", "/v1/command", payload);
  }

  async waitForOperation(
    operationId: string,
    timeoutMs: number,
  ): Promise<{ phase: string; error?: string | null }> {
    const deadline = Date.now() + timeoutMs;
    while (true) {
      const remaining = Math.max(0, deadline - Date.now());
      const waitMs = Math.min(remaining, this.defaultWaitMs);
      const query = waitMs > 0 ? `?wait_ms=${waitMs}` : "";
      const res = await this.request<{
        operation: { phase: string; error?: string | null };
      }>("GET", `/v1/operation/${encodeURIComponent(operationId)}${query}`);
      if (res.operation.phase !== "Pending") {
        return res.operation;
      }
      if (Date.now() >= deadline) {
        throw new Error(`timed out waiting for operation ${operationId} after ${timeoutMs}ms`);
      }
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  }

  async waitForObservedState(
    tenant: string,
    sandbox: string,
    expected: string,
    timeoutMs: number,
  ): Promise<SandboxRecordView> {
    const deadline = Date.now() + timeoutMs;
    while (true) {
      const record = await this.command<SandboxRecordView>({
        op: "get",
        tenant,
        sandbox,
      });
      if (record.observed === expected) {
        return record;
      }
      if (record.observed === "Failed") {
        throw new Error(`sandbox ${sandbox} entered Failed while waiting for ${expected}`);
      }
      if (Date.now() >= deadline) {
        throw new Error(
          `timed out waiting for sandbox ${sandbox} to reach ${expected} (observed=${record.observed})`,
        );
      }
      await new Promise((resolve) => setTimeout(resolve, 40));
    }
  }

  async auditEvents(): Promise<AuditEventView[]> {
    const res = await this.request<{ events: AuditEventView[] }>("GET", "/v1/audit");
    return res.events;
  }

  async meteringUsage(options?: {
    tenant?: string;
    fromUnixMs?: number;
    toUnixMs?: number;
  }): Promise<MeteringReport> {
    const params = new URLSearchParams();
    if (options?.tenant !== undefined) {
      params.set("tenant", options.tenant);
    }
    if (options?.fromUnixMs !== undefined) {
      params.set("from_unix_ms", String(options.fromUnixMs));
    }
    if (options?.toUnixMs !== undefined) {
      params.set("to_unix_ms", String(options.toUnixMs));
    }
    const qs = params.toString();
    const path = qs.length > 0 ? `/v1/metering/usage?${qs}` : "/v1/metering/usage";
    return this.request<MeteringReport>("GET", path);
  }

  async defragNodes(options?: {
    dryRun?: boolean;
    maxSourceUtilizationPct?: number;
    maxMigrations?: number;
    protectBusySandboxes?: boolean;
  }): Promise<DefragExecutionReport> {
    const payload: Record<string, unknown> = {};
    if (options?.dryRun !== undefined) {
      payload.dry_run = options.dryRun;
    }
    if (options?.maxSourceUtilizationPct !== undefined) {
      payload.max_source_utilization_pct = options.maxSourceUtilizationPct;
    }
    if (options?.maxMigrations !== undefined) {
      payload.max_migrations = options.maxMigrations;
    }
    if (options?.protectBusySandboxes !== undefined) {
      payload.protect_busy_sandboxes = options.protectBusySandboxes;
    }
    return this.request<DefragExecutionReport>("POST", "/v1/nodes/defrag", payload);
  }

  async rebalanceNodes(options?: {
    dryRun?: boolean;
    maxHostMemoryUsedPct?: number;
    maxMigrations?: number;
    protectBusySandboxes?: boolean;
    allowBusyOnPreempting?: boolean;
  }): Promise<RebalanceExecutionReport> {
    const payload: Record<string, unknown> = {};
    if (options?.dryRun !== undefined) {
      payload.dry_run = options.dryRun;
    }
    if (options?.maxHostMemoryUsedPct !== undefined) {
      payload.max_host_memory_used_pct = options.maxHostMemoryUsedPct;
    }
    if (options?.maxMigrations !== undefined) {
      payload.max_migrations = options.maxMigrations;
    }
    if (options?.protectBusySandboxes !== undefined) {
      payload.protect_busy_sandboxes = options.protectBusySandboxes;
    }
    if (options?.allowBusyOnPreempting !== undefined) {
      payload.allow_busy_on_preempting = options.allowBusyOnPreempting;
    }
    return this.request<RebalanceExecutionReport>("POST", "/v1/nodes/rebalance", payload);
  }

  async prewarmNodes(options: {
    items: Array<{
      templateId?: string;
      imageRef?: string;
      affinityKey?: string;
      targetNodes?: number;
      allNodes?: boolean;
      includeMemory?: boolean;
    }>;
    pool?: string;
    targetNodes?: number;
    allNodes?: boolean;
  }): Promise<Record<string, unknown>> {
    const payload: Record<string, unknown> = {
      tenant: this.tenant,
      items: options.items.map((item) => ({
        ...(item.templateId !== undefined ? { template_id: item.templateId } : {}),
        ...(item.imageRef !== undefined ? { image_ref: item.imageRef } : {}),
        ...(item.affinityKey !== undefined ? { affinity_key: item.affinityKey } : {}),
        ...(item.targetNodes !== undefined ? { target_nodes: item.targetNodes } : {}),
        ...(item.allNodes !== undefined ? { all_nodes: item.allNodes } : {}),
        ...(item.includeMemory !== undefined ? { include_memory: item.includeMemory } : {}),
      })),
    };
    if (options.pool !== undefined) {
      payload.pool = options.pool;
    }
    if (options.targetNodes !== undefined) {
      payload.target_nodes = options.targetNodes;
    }
    if (options.allNodes !== undefined) {
      payload.all_nodes = options.allNodes;
    }
    return this.request<Record<string, unknown>>("POST", "/v1/nodes/prewarm", payload);
  }

  async claimPending(): Promise<{ assigned: Array<Record<string, unknown>> }> {
    return this.request<{ assigned: Array<Record<string, unknown>> }>(
      "POST",
      "/v1/nodes/claim-pending",
      {},
    );
  }

  async reconcileAutoscaler(options?: {
    dryRun?: boolean;
    nowUnixMs?: number;
    leaseTtlMs?: number;
    holder?: string;
  }): Promise<AutoscalerReconcileReport> {
    const payload: Record<string, unknown> = {};
    if (options?.dryRun !== undefined) {
      payload.dry_run = options.dryRun;
    }
    if (options?.nowUnixMs !== undefined) {
      payload.now_unix_ms = options.nowUnixMs;
    }
    if (options?.leaseTtlMs !== undefined) {
      payload.lease_ttl_ms = options.leaseTtlMs;
    }
    if (options?.holder !== undefined) {
      payload.holder = options.holder;
    }
    return this.request<AutoscalerReconcileReport>("POST", "/v1/autoscaler/reconcile", payload);
  }

  /** Looks up live pool/node routing metadata for a sandbox (`GET /v1/ingress/route/{id}`). */
  async getIngressRoute(sandboxId: string): Promise<IngressRouteView> {
    return this.request<IngressRouteView>(
      "GET",
      `/v1/ingress/route/${encodeURIComponent(sandboxId)}`,
    );
  }

  /**
   * Mints a host-isolated subdomain preview URL (and signed HMAC-SHA256 token
   * when `MABOX_PREVIEW_SIGNING_SECRET` is configured on the control server).
   */
  async createPreviewUrl(
    sandboxId: string,
    port: number,
    options?: PreviewUrlOptions,
  ): Promise<PreviewUrlView> {
    const payload: Record<string, unknown> = {
      tenant: options?.tenant ?? this.tenant,
      sandbox: sandboxId,
      port,
    };
    if (options?.path !== undefined) {
      payload.path = options.path;
    }
    if (options?.ttlSecs !== undefined) {
      payload.ttl_secs = options.ttlSecs;
    }
    if (options?.scheme !== undefined) {
      payload.scheme = options.scheme;
    }
    return this.request<PreviewUrlView>("POST", "/v1/sandboxes/preview-url", payload);
  }

  /** Lists healthy dynamically registered pool-local `mabox-edge-proxy` instances. */
  async listEdges(pool?: string): Promise<EdgeInstanceView[]> {
    const qs = pool ? `?pool=${encodeURIComponent(pool)}` : "";
    const res = await this.request<{ edges: EdgeInstanceView[] }>("GET", `/v1/edges${qs}`);
    return res.edges;
  }

  /** Fetches control-plane release, schema, protocol range, and drain status (`GET /v1/version`). */
  async getVersion(): Promise<ControlVersionView> {
    return this.request<ControlVersionView>("GET", "/v1/version");
  }

  /**
   * Fetches active and rotated Ed25519 attestation public keys for offline
   * verification of execution and checkpoint receipts (`GET /v1/attestations/public-keys`).
   */
  async getAttestationPublicKeys(options?: { nodeId?: string }): Promise<AttestationKeySet> {
    const qs = options?.nodeId ? `?node_id=${encodeURIComponent(options.nodeId)}` : "";
    return this.request<AttestationKeySet>("GET", `/v1/attestations/public-keys${qs}`);
  }

  /** Lists all worker nodes with lifecycle state, release, compat classes, and capacity. */
  async listNodes(): Promise<NodeCapacityView[]> {
    const res = await this.request<{ nodes: NodeCapacityView[] }>("GET", "/v1/nodes");
    return res.nodes;
  }

  /** Cordons a worker node so no new sandboxes schedule onto it. */
  async cordonNode(nodeId: string, reason?: string): Promise<NodeCapacityView> {
    return this.request<NodeCapacityView>(
      "POST",
      `/v1/nodes/${encodeURIComponent(nodeId)}/cordon`,
      reason !== undefined ? { reason } : {},
    );
  }

  /** Returns a cordoned or draining worker node to active scheduling. */
  async uncordonNode(nodeId: string): Promise<NodeCapacityView> {
    return this.request<NodeCapacityView>(
      "POST",
      `/v1/nodes/${encodeURIComponent(nodeId)}/uncordon`,
      {},
    );
  }

  /** Transitions a worker node to `Draining` and plans disruption-aware migrations. */
  async drainNode(
    nodeId: string,
    options?: { reason?: string; deadlineMs?: number; maxMigrations?: number; dryRun?: boolean },
  ): Promise<{ node: NodeCapacityView; drain_report: RebalanceExecutionReport }> {
    return this.request<{ node: NodeCapacityView; drain_report: RebalanceExecutionReport }>(
      "POST",
      `/v1/nodes/${encodeURIComponent(nodeId)}/drain`,
      {
        ...(options?.reason !== undefined ? { reason: options.reason } : {}),
        ...(options?.deadlineMs !== undefined ? { deadline_ms: options.deadlineMs } : {}),
        ...(options?.maxMigrations !== undefined ? { max_migrations: options.maxMigrations } : {}),
        ...(options?.dryRun !== undefined ? { dry_run: options.dryRun } : {}),
      },
    );
  }

  /** Registers an immutable `ReleaseManifest` bundle (`POST /v1/releases`). */
  async registerRelease(manifest: ReleaseManifest): Promise<ReleaseManifest> {
    return this.request<ReleaseManifest>("POST", "/v1/releases", manifest);
  }

  /** Lists registered releases newest first (`GET /v1/releases`). */
  async listReleases(): Promise<ReleaseManifest[]> {
    const res = await this.request<{ releases: ReleaseManifest[] }>("GET", "/v1/releases");
    return res.releases;
  }

  /** Inspects a single release manifest (`GET /v1/releases/{release_id}`). */
  async getRelease(releaseId: string): Promise<ReleaseManifest> {
    return this.request<ReleaseManifest>("GET", `/v1/releases/${encodeURIComponent(releaseId)}`);
  }

  /** Starts a progressive multi-plane rollout (`POST /v1/rollouts`). */
  async startRollout(options: StartRolloutOptions): Promise<RolloutRecord> {
    return this.request<RolloutRecord>("POST", "/v1/rollouts", {
      ...(options.rolloutId !== undefined ? { rollout_id: options.rolloutId } : {}),
      pool: options.pool ?? "default",
      ...(options.fromReleaseId !== undefined ? { from_release_id: options.fromReleaseId } : {}),
      target_release_id: options.targetReleaseId,
      ...(options.strategy !== undefined ? { strategy: options.strategy } : {}),
      ...(options.waves !== undefined ? { waves: options.waves } : {}),
      ...(options.bakeWindowSecs !== undefined ? { bake_window_secs: options.bakeWindowSecs } : {}),
      ...(options.sloGuardrails !== undefined ? { slo_guardrails: options.sloGuardrails } : {}),
      ...(options.autoPromote !== undefined ? { auto_promote: options.autoPromote } : {}),
      ...(options.autoRollback !== undefined ? { auto_rollback: options.autoRollback } : {}),
      ...(options.maxSurge !== undefined ? { max_surge: options.maxSurge } : {}),
      ...(options.drainDeadlineMs !== undefined ? { drain_deadline_ms: options.drainDeadlineMs } : {}),
    });
  }

  /** Lists rollouts, optionally filtered by pool (`GET /v1/rollouts`). */
  async listRollouts(pool?: string): Promise<RolloutRecord[]> {
    const qs = pool ? `?pool=${encodeURIComponent(pool)}` : "";
    const res = await this.request<{ rollouts: RolloutRecord[] }>("GET", `/v1/rollouts${qs}`);
    return res.rollouts;
  }

  /** Fetches live rollout state including freshly evaluated cohort SLO metrics. */
  async getRollout(rolloutId: string): Promise<RolloutRecord> {
    return this.request<RolloutRecord>("GET", `/v1/rollouts/${encodeURIComponent(rolloutId)}`);
  }

  /** Evaluates SLO & Golden Snapshot gates and advances to the next rollout phase/wave. */
  async promoteRollout(
    rolloutId: string,
    options?: { force?: boolean },
  ): Promise<RolloutPromoteResult> {
    return this.request<RolloutPromoteResult>(
      "POST",
      `/v1/rollouts/${encodeURIComponent(rolloutId)}/promote`,
      { force: Boolean(options?.force) },
    );
  }

  /**
   * Promotes a sandbox to a Serverless Service (`POST /v1/sandboxes/{id}/promote`).
   */
  async promoteSandbox(
    sandboxId: string,
    options: PromoteSandboxOptions,
  ): Promise<PromoteSandboxResultView> {
    return this.services.promoteSandbox(sandboxId, options);
  }

  /** Pauses a running rollout (`POST /v1/rollouts/{rollout_id}/pause`). */
  async pauseRollout(rolloutId: string): Promise<RolloutRecord> {
    return this.request<RolloutRecord>(
      "POST",
      `/v1/rollouts/${encodeURIComponent(rolloutId)}/pause`,
      {},
    );
  }

  /** Resumes a paused rollout (`POST /v1/rollouts/{rollout_id}/resume`). */
  async resumeRollout(rolloutId: string): Promise<RolloutRecord> {
    return this.request<RolloutRecord>(
      "POST",
      `/v1/rollouts/${encodeURIComponent(rolloutId)}/resume`,
      {},
    );
  }

  /** Triggers `<10s` instant rollback (`POST /v1/rollouts/{rollout_id}/rollback`). */
  async rollbackRollout(rolloutId: string, reason?: string): Promise<RolloutRollbackResult> {
    return this.request<RolloutRollbackResult>(
      "POST",
      `/v1/rollouts/${encodeURIComponent(rolloutId)}/rollback`,
      reason !== undefined ? { reason } : {},
    );
  }

  /**
   * Mints a short-lived `scope="agent"` HMAC token strictly scoped to
   * `/_mabox/agent/{sandbox}/*` data-plane endpoints (rejected on browser preview subdomains).
   */
  async createAgentToken(
    sandboxId: string,
    options?: { ttlSecs?: number; tenant?: string },
  ): Promise<AgentTokenView> {
    const payload: Record<string, unknown> = {
      tenant: options?.tenant ?? this.tenant,
      sandbox: sandboxId,
    };
    if (options?.ttlSecs !== undefined) {
      payload.ttl_secs = options.ttlSecs;
    }
    return this.request<AgentTokenView>("POST", "/v1/sandboxes/agent-token", payload);
  }

  /** Lists durable checkpoints for a tenant, optionally filtered to one sandbox. */
  async listCheckpoints(options?: {
    tenant?: string;
    sandbox?: string;
  }): Promise<CheckpointRecordView[]> {
    const tenant = options?.tenant ?? this.tenant;
    const qs = new URLSearchParams({ tenant });
    const path = options?.sandbox
      ? `/v1/sandboxes/${encodeURIComponent(options.sandbox)}/checkpoints?${qs.toString()}`
      : `/v1/checkpoints?${qs.toString()}`;
    const res = await this.request<{ checkpoints: CheckpointRecordView[] }>("GET", path);
    return res.checkpoints;
  }

  /** Fetches one durable checkpoint record by `(sandboxId, checkpointId)`. */
  async getCheckpoint(
    sandboxId: string,
    checkpointId: string,
    options?: { tenant?: string; waitMs?: number },
  ): Promise<CheckpointRecordView> {
    const params = new URLSearchParams({ tenant: options?.tenant ?? this.tenant });
    if (options?.waitMs !== undefined && options.waitMs > 0) {
      params.set("wait_ms", String(options.waitMs));
    }
    return this.request<CheckpointRecordView>(
      "GET",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/checkpoints/${encodeURIComponent(checkpointId)}?${params.toString()}`,
    );
  }

  /**
   * Deletes an unpinned checkpoint and triggers worker manifest removal + CAS GC reclaim.
   * Rejects with `MaboxApiError(409)` when pinned by an active sandbox, template, or in-flight restore.
   */
  async deleteCheckpoint(
    sandboxId: string,
    checkpointId: string,
    options?: { tenant?: string; waitMs?: number },
  ): Promise<DeleteCheckpointResult> {
    const params = new URLSearchParams({ tenant: options?.tenant ?? this.tenant });
    if (options?.waitMs !== undefined && options.waitMs > 0) {
      params.set("wait_ms", String(options.waitMs));
    }
    return this.request<DeleteCheckpointResult>(
      "DELETE",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/checkpoints/${encodeURIComponent(checkpointId)}?${params.toString()}`,
    );
  }

  /**
   * Mints a scoped multi-tenant RBAC API key (`POST /v1/keys`, admin only).
   * The `plaintext_token` (`mbx_<key_id>.<secret>`) is returned once and never stored in plaintext.
   */
  async createApiKey(options: {
    tenant?: string;
    role: ApiKeyRole;
    keyId?: string;
    description?: string;
    expiresInSecs?: number;
    expiresAtUnixMs?: number;
  }): Promise<CreatedApiKeyView> {
    const payload: Record<string, unknown> = {
      tenant: options.tenant ?? (options.role === "admin" ? "*" : this.tenant),
      role: options.role,
    };
    if (options.keyId !== undefined) {
      payload.key_id = options.keyId;
    }
    if (options.description !== undefined) {
      payload.description = options.description;
    }
    if (options.expiresInSecs !== undefined) {
      payload.expires_in_secs = options.expiresInSecs;
    }
    if (options.expiresAtUnixMs !== undefined) {
      payload.expires_at_unix_ms = options.expiresAtUnixMs;
    }
    return this.request<CreatedApiKeyView>("POST", "/v1/keys", payload);
  }

  /** Lists non-secret API key metadata (`GET /v1/keys`, admin only). */
  async listApiKeys(options?: { tenant?: string }): Promise<ApiKeyRecordView[]> {
    const path = options?.tenant
      ? `/v1/keys?tenant=${encodeURIComponent(options.tenant)}`
      : "/v1/keys";
    const res = await this.request<{ keys: ApiKeyRecordView[] }>("GET", path);
    return res.keys;
  }

  /** Immediately revokes an API key (`DELETE /v1/keys/{keyId}`, admin only). */
  async revokeApiKey(keyId: string): Promise<RevokedApiKeyView> {
    return this.request<RevokedApiKeyView>(
      "DELETE",
      `/v1/keys/${encodeURIComponent(keyId)}`,
    );
  }

  /** Returns live resource consumption and configured quota ceilings (`GET /v1/quotas`). */
  async getQuotas(options?: { tenant?: string }): Promise<TenantQuotaView> {
    const tenant = options?.tenant ?? this.tenant;
    const params = new URLSearchParams({ tenant });
    return this.request<TenantQuotaView>("GET", `/v1/quotas?${params.toString()}`);
  }
}

/**
 * Durable incremental checkpoint handle capable of sub-100ms CoW `fork()`
 * via mabox UFFD lazy memory restore.
 */
export class Checkpoint {
  readonly id: string;
  readonly sourceSandbox: string;
  readonly tenant: string;
  readonly #client: MaboxClient;
  readonly #parent: Sandbox;

  constructor(params: {
    id: string;
    sourceSandbox: string;
    tenant: string;
    client: MaboxClient;
    parent: Sandbox;
  }) {
    this.id = params.id;
    this.sourceSandbox = params.sourceSandbox;
    this.tenant = params.tenant;
    this.#client = params.client;
    this.#parent = params.parent;
  }

  /**
   * Forks an independent copy-on-write child sandbox from this checkpoint
   * and boots it via UFFD lazy memory restore.
   */
  async fork(options?: ForkOptions): Promise<Sandbox> {
    const childId = options?.sandboxId ?? randomId("fork");
    const childTenant = options?.tenant ?? this.tenant;
    const timeoutMs = options?.readyTimeoutMs ?? 30_000;
    const parentState = await this.#parent.refresh();
    const resizing =
      options?.vcpuCount !== undefined ||
      options?.memoryMib !== undefined ||
      options?.diskSizeMib !== undefined;
    const targetNode =
      options?.nodeId ??
      (options?.restoreMode === "disk" || options?.restoreMode === "auto" || resizing
        ? "auto"
        : (parentState.assigned_node ?? (await this.#client.selectHealthyNode())));

    const policyOverride = options?.policyOverride
      ? buildPolicyWire(options.policyOverride)
      : undefined;

    const forked = await this.#client.command<OperationResponseView>({
      op: "fork",
      source_tenant: this.tenant,
      source_sandbox: this.sourceSandbox,
      child_tenant: childTenant,
      child_sandbox: childId,
      checkpoint_id: options?.checkpointId ?? this.id,
      idempotency_key: randomId("fork"),
      now_unix_ms: Date.now(),
      ...(policyOverride ? { policy_override: policyOverride } : {}),
      ...(options?.restoreMode ? { restore_mode: options.restoreMode } : {}),
      ...(options?.vcpuCount !== undefined ? { vcpu_count: options.vcpuCount } : {}),
      ...(options?.memoryMib !== undefined ? { memory_mib: options.memoryMib } : {}),
      ...(options?.diskSizeMib !== undefined ? { disk_size_mib: options.diskSizeMib } : {}),
    });
    const assigned = await this.#client.command<OperationResponseView>({
      op: "assign",
      tenant: childTenant,
      sandbox: childId,
      node_id: targetNode,
      expected_revision: forked.sandbox.revision,
      idempotency_key: randomId("assign"),
    });
    const opResult = await this.#client.waitForOperation(assigned.operation_id, timeoutMs);
    if (opResult.phase === "Failed") {
      throw new Error(opResult.error ?? `fork assign failed for ${childId}`);
    }
    const running = await this.#client.waitForObservedState(
      childTenant,
      childId,
      "Running",
      timeoutMs,
    );
    return Sandbox.fromRecord(this.#client, running);
  }

  /** Rolls back the parent sandbox to this exact checkpoint. */
  async restore(options?: RestoreOptions): Promise<SandboxRecordView> {
    return this.#parent.restore(this.id, options);
  }

  /** Deletes this checkpoint (fails with 409 if still pinned) and triggers GC reclaim. */
  async delete(options?: { waitMs?: number }): Promise<DeleteCheckpointResult> {
    return this.#client.deleteCheckpoint(this.sourceSandbox, this.id, {
      tenant: this.tenant,
      waitMs: options?.waitMs,
    });
  }
}

/**
 * High-level Gondolin-inspired sandbox handle backed by mabox's Firecracker
 * microVM control plane (supports `await using`, streaming `ExecProcess`,
 * `fs.*`, `checkpoint().fork()`, `transaction()`, and `asTools()`).
 */
export class Sandbox {
  readonly id: string;
  readonly tenant: string;
  readonly client: MaboxClient;
  readonly fs: SandboxFS;
  #record: SandboxRecordView;
  #nextRequestId = 1;
  #destroyed = false;

  private constructor(client: MaboxClient, record: SandboxRecordView) {
    this.client = client;
    this.id = record.sandbox;
    this.tenant = record.tenant;
    this.#record = record;
    const directFs: DirectFsDriver = client.edgeEndpoint
      ? {
          readFile: async (path: string, maxBytes?: number): Promise<Uint8Array> => {
            const res = await client.edgeRequest<{
              data?: number[];
              data_base64?: string;
            }>("POST", `/_mabox/agent/${encodeURIComponent(this.id)}/fs/read`, {
              path,
              ...(maxBytes !== undefined ? { max_bytes: maxBytes } : {}),
            });
            if (res.data) {
              return new Uint8Array(res.data);
            }
            return Uint8Array.from(Buffer.from(res.data_base64 ?? "", "base64"));
          },
          writeFile: async (
            path: string,
            data: Uint8Array,
            options?: { createParents?: boolean; mode?: number },
          ): Promise<void> => {
            await client.edgeRequest("POST", `/_mabox/agent/${encodeURIComponent(this.id)}/fs/write`, {
              path,
              data_base64: Buffer.from(data).toString("base64"),
              ...(options?.createParents !== undefined
                ? { create_parents: options.createParents }
                : {}),
              ...(options?.mode !== undefined ? { mode: options.mode } : {}),
            });
          },
          stat: async (path: string): Promise<PathStat> => {
            const res = await client.edgeRequest<{
              exists: boolean;
              is_dir: boolean;
              is_file: boolean;
              size_bytes: number;
              mode: number;
            }>("POST", `/_mabox/agent/${encodeURIComponent(this.id)}/fs/stat`, { path });
            return {
              exists: res.exists,
              isDir: res.is_dir,
              isFile: res.is_file,
              sizeBytes: res.size_bytes,
              mode: res.mode,
            };
          },
          listDir: async (path: string): Promise<DirEntry[]> => {
            const res = await client.edgeRequest<{
              entries: Array<{
                name: string;
                is_dir: boolean;
                is_file: boolean;
                size_bytes: number;
                mode: number;
              }>;
            }>("POST", `/_mabox/agent/${encodeURIComponent(this.id)}/fs/list`, { path });
            return res.entries.map((e) => ({
              name: e.name,
              isDir: e.is_dir,
              isFile: e.is_file,
              sizeBytes: e.size_bytes,
              mode: e.mode,
            }));
          },
          uploadArchive: async (
            destDir: string,
            tarBytes: Uint8Array,
            options?: ArchiveUploadOptions,
          ): Promise<ArchiveTransferResult> => {
            const params = new URLSearchParams({ path: destDir });
            if (options?.createParents) {
              params.set("create_parents", "true");
            }
            if (options?.maxBytes !== undefined) {
              params.set("max_bytes", String(options.maxBytes));
            }
            const res = await client.edgePutBytesJson<{ total_bytes: number; entries: number }>(
              `/_mabox/agent/${encodeURIComponent(this.id)}/archive?${params.toString()}`,
              tarBytes,
              "application/x-tar",
            );
            return { totalBytes: res.total_bytes, entries: res.entries };
          },
          downloadArchive: async (
            remotePath: string,
            options?: ArchiveDownloadOptions,
          ): Promise<Uint8Array> => {
            const params = new URLSearchParams({ path: remotePath });
            if (options?.maxBytes !== undefined) {
              params.set("max_bytes", String(options.maxBytes));
            }
            return client.edgeRequestBytes(
              "GET",
              `/_mabox/agent/${encodeURIComponent(this.id)}/archive?${params.toString()}`,
              { accept: "application/x-tar" },
            );
          },
        }
      : {
          fallbackOnUnsupported: true,
          readFile: async (path: string, maxBytes?: number): Promise<Uint8Array> => {
            const params = new URLSearchParams({ tenant: this.tenant, path });
            if (maxBytes !== undefined) {
              params.set("max_bytes", String(maxBytes));
            }
            return client.requestBytes(
              "GET",
              `/v1/sandboxes/${encodeURIComponent(this.id)}/fs?${params.toString()}`,
              { accept: "application/octet-stream" },
            );
          },
          writeFile: async (
            path: string,
            data: Uint8Array,
            options?: { createParents?: boolean; mode?: number },
          ): Promise<void> => {
            const params = new URLSearchParams({ tenant: this.tenant, path });
            if (options?.createParents) {
              params.set("create_parents", "true");
            }
            if (options?.mode !== undefined) {
              params.set("mode", String(options.mode));
            }
            await client.putBytesJson(
              `/v1/sandboxes/${encodeURIComponent(this.id)}/fs?${params.toString()}`,
              data,
              "application/octet-stream",
            );
          },
          stat: async (path: string): Promise<PathStat> => {
            const params = new URLSearchParams({ tenant: this.tenant, path });
            const res = await client.request<{
              exists: boolean;
              is_dir: boolean;
              is_file: boolean;
              size_bytes: number;
              mode: number;
            }>(
              "GET",
              `/v1/sandboxes/${encodeURIComponent(this.id)}/fs/stat?${params.toString()}`,
            );
            return {
              exists: res.exists,
              isDir: res.is_dir,
              isFile: res.is_file,
              sizeBytes: res.size_bytes,
              mode: res.mode,
            };
          },
          listDir: async (path: string): Promise<DirEntry[]> => {
            const params = new URLSearchParams({ tenant: this.tenant, path });
            const res = await client.request<{
              entries: Array<{
                name: string;
                is_dir: boolean;
                is_file: boolean;
                size_bytes: number;
                mode: number;
              }>;
            }>(
              "GET",
              `/v1/sandboxes/${encodeURIComponent(this.id)}/fs/list?${params.toString()}`,
            );
            return res.entries.map((e) => ({
              name: e.name,
              isDir: e.is_dir,
              isFile: e.is_file,
              sizeBytes: e.size_bytes,
              mode: e.mode,
            }));
          },
          uploadArchive: async (
            destDir: string,
            tarBytes: Uint8Array,
            options?: ArchiveUploadOptions,
          ): Promise<ArchiveTransferResult> => {
            const params = new URLSearchParams({ tenant: this.tenant, path: destDir });
            if (options?.createParents) {
              params.set("create_parents", "true");
            }
            if (options?.maxBytes !== undefined) {
              params.set("max_bytes", String(options.maxBytes));
            }
            if (options?.waitMs !== undefined) {
              params.set("wait_ms", String(options.waitMs));
            }
            const res = await client.putBytesJson<{ total_bytes: number; entries: number }>(
              `/v1/sandboxes/${encodeURIComponent(this.id)}/archive?${params.toString()}`,
              tarBytes,
              "application/x-tar",
            );
            return { totalBytes: res.total_bytes, entries: res.entries };
          },
          downloadArchive: async (
            remotePath: string,
            options?: ArchiveDownloadOptions,
          ): Promise<Uint8Array> => {
            const params = new URLSearchParams({ tenant: this.tenant, path: remotePath });
            if (options?.maxBytes !== undefined) {
              params.set("max_bytes", String(options.maxBytes));
            }
            if (options?.waitMs !== undefined) {
              params.set("wait_ms", String(options.waitMs));
            }
            return client.requestBytes(
              "GET",
              `/v1/sandboxes/${encodeURIComponent(this.id)}/archive?${params.toString()}`,
              { accept: "application/x-tar" },
            );
          },
        };
    this.fs = new SandboxFS((cmd, opts) => this.exec(cmd, opts), directFs);
  }

  static fromRecord(client: MaboxClient, record: SandboxRecordView): Sandbox {
    return new Sandbox(client, record);
  }

  /**
   * Creates, assigns, and waits until a microVM sandbox is `Running`.
   */
  static async create(options: SandboxCreateOptions = {}): Promise<Sandbox> {
    const client = new MaboxClient(options);
    const sandboxId = options.sandboxId ?? randomId("sb");
    const timeoutMs = options.readyTimeoutMs ?? 30_000;
    const queueIfUnavailable = Boolean(options.queueIfUnavailable);
    const nodeId = queueIfUnavailable || options.pool
      ? (options.nodeId ?? "auto")
      : (options.nodeId ??
        (await client.selectHealthyNode(options.vcpuCount ?? 1, options.memoryMib ?? 256)));
    const policy = buildPolicyWire({
      profile: options.profile,
      harness: options.harness,
      pool: options.pool,
      diskSizeMib: options.diskSizeMib,
      ephemeral: options.ephemeral,
      checkpointDurability: options.checkpointDurability,
      restoreMode: options.restoreMode,
      disruption: options.disruption,
      affinityKey: options.affinityKey,
      network: options.network,
      secrets: options.secrets,
      mounts: options.mounts,
      autopause: options.autopause,
      labels: options.labels,
      isolation: options.isolation,
      cpuMillicores: options.cpuMillicores,
      gpuCount: options.gpuCount,
      lazyCompute: options.lazyCompute,
      dormantIdleMs: options.dormantIdleMs,
    });

    const created = await client.command<OperationResponseView>({
      op: "create",
      tenant: client.tenant,
      sandbox: sandboxId,
      ...(options.template ? { template: options.template } : {}),
      ...(options.profile ? { profile: options.profile } : {}),
      ...(options.harness ? { harness: options.harness } : {}),
      ...(options.pool ? { pool: options.pool } : {}),
      ...(options.labels && Object.keys(options.labels).length > 0
        ? { labels: options.labels }
        : {}),
      spec: {
        image_ref: options.imageRef ?? "/rootfs.ext4",
        vcpu_count: options.vcpuCount ?? 1,
        memory_mib: options.memoryMib ?? 256,
        ...(options.diskSizeMib !== undefined ? { disk_size_mib: options.diskSizeMib } : {}),
        ...(options.hardTtlMs !== undefined ? { hard_ttl_ms: options.hardTtlMs } : {}),
        ...(options.leaseTtlMs !== undefined ? { lease_ttl_ms: options.leaseTtlMs } : {}),
        renewal_window_ms: options.renewalWindowMs ?? 30_000,
      },
      policy,
      idempotency_key: randomId("create"),
      now_unix_ms: Date.now(),
    });

    const assigned = await client.command<
      OperationResponseView | { queued: true; tenant: string; sandbox: string; revision: number }
    >({
      op: "assign",
      tenant: client.tenant,
      sandbox: sandboxId,
      node_id: nodeId,
      expected_revision: created.sandbox.revision,
      idempotency_key: randomId("assign"),
      ...(queueIfUnavailable ? { queue_if_unavailable: true } : {}),
    });
    if (!("queued" in assigned && assigned.queued)) {
      const opResult = await client.waitForOperation(assigned.operation_id, timeoutMs);
      if (opResult.phase === "Failed") {
        throw new Error(opResult.error ?? `assign failed for ${sandboxId}`);
      }
    }
    const targetObserved = options.lazyCompute ? "Dormant" : "Running";
    const running = await client.waitForObservedState(
      client.tenant,
      sandboxId,
      targetObserved,
      timeoutMs,
    );
    return new Sandbox(client, running);
  }

  get record(): SandboxRecordView {
    return this.#record;
  }

  get revision(): number {
    return this.#record.revision;
  }

  get policy(): SandboxPolicyWire {
    return this.#record.policy;
  }

  async refresh(): Promise<SandboxRecordView> {
    this.#record = await this.client.command<SandboxRecordView>({
      op: "get",
      tenant: this.tenant,
      sandbox: this.id,
    });
    return this.#record;
  }

  /** Promotes this sandbox to a Serverless Service (`POST /v1/sandboxes/{id}/promote`). */
  async promote(options: Omit<PromoteSandboxOptions, "tenant">): Promise<PromoteSandboxResultView> {
    return this.client.promoteSandbox(this.id, { ...options, tenant: this.tenant });
  }

  /**
   * Executes a command inside the guest microVM, returning a Gondolin-style
   * Thenable {@link ExecProcess} that can be awaited directly OR streamed via
   * `proc.stdout` / `proc.stderr` / `proc.lines()`.
   *
   * - Passing a `string` runs `/bin/sh -lc <command>`.
   * - Passing `[program, ...args]` executes directly without a shell.
   */
  exec(
    command: string | readonly [string, ...string[]],
    options?: ExecOptions,
  ): ExecProcess {
    const { program, args } = normalizeCommand(command);
    const requestId = this.#nextRequestId++;
    const waitMs = options?.waitMs ?? this.client.defaultWaitMs;
    const idempotencyKey = options?.idempotencyKey ?? randomId("exec");

    // Wave 9 zero-DB data plane: when `edgeEndpoint` is configured, stream directly
    // through `mabox-edge-proxy` -> `MaboxMux` -> `vsock:1024` with zero PG writes!
    if (this.client.edgeEndpoint) {
      const execId = `edge-${this.id}-${requestId}-${randomBytes(4).toString("hex")}`;
      const edgePayload = {
        request_id: requestId,
        exec_id: execId,
        program,
        args,
        cwd: options?.cwd ?? null,
        ...(options?.env && Object.keys(options.env).length > 0 ? { env: options.env } : {}),
        ...(options?.timeoutMs !== undefined ? { timeout_ms: options.timeoutMs } : {}),
      };
      const basePath = `/_mabox/agent/${encodeURIComponent(this.id)}`;
      return new ExecProcess({
        start: async () => ({ operationId: execId }),
        stream: async function* () {
          for await (const event of this.client.streamEdgeNdjson<ExecStreamEvent>(
            `${basePath}/exec/stream`,
            edgePayload,
          )) {
            yield event;
          }
        }.bind(this),
        awaitResult: async (operationId: string) => {
          const res = await this.client.edgeRequest<{
            stdout: number[];
            stderr: number[];
            exit_code: number;
            error?: string | null;
          }>("POST", `${basePath}/exec`, edgePayload);
          if (res.error) {
            throw new Error(res.error);
          }
          return new ExecResult({
            operationId,
            stdout: new Uint8Array(res.stdout),
            stderr: new Uint8Array(res.stderr),
            exitCode: res.exit_code,
          });
        },
        signal: async (operationId: string, signal: ExecSignal) => {
          const res = await this.client.edgeRequest<{
            exec_id?: string;
            delivered: boolean;
            pid?: number | null;
            error?: string | null;
          }>("POST", `${basePath}/exec/signal`, {
            exec_id: operationId,
            signal,
          });
          return {
            operation_id: res.exec_id ?? operationId,
            signal,
            delivered: res.delivered,
            pid: res.pid ?? null,
            already_finished: !res.delivered && !res.error,
            error: res.error ?? null,
          };
        },
      });
    }

    return new ExecProcess({
      start: async (preferStream?: boolean) => {
        const latest = await this.refresh();
        const effectiveWaitMs =
          options?.stream || (preferStream && options?.waitMs === undefined) ? 0 : waitMs;
        const response = await this.client.request<{
          operation_id: string;
          sandbox: SandboxRecordView;
          phase?: string;
          error?: string | null;
          result?: {
            stdout: number[];
            stderr: number[];
            exit_code: number;
            error?: string | null;
            attestation?: SignedExecutionAttestation | null;
          } | null;
        }>("POST", "/v1/exec", {
          tenant: this.tenant,
          sandbox: this.id,
          expected_revision: latest.revision,
          idempotency_key: idempotencyKey,
          request_id: requestId,
          program,
          args,
          cwd: options?.cwd ?? null,
          ...(options?.env && Object.keys(options.env).length > 0 ? { env: options.env } : {}),
          ...(options?.timeoutMs !== undefined ? { timeout_ms: options.timeoutMs } : {}),
          wait_ms: effectiveWaitMs,
        });
        this.#record = response.sandbox;
        if (response.phase === "Failed") {
          throw new Error(response.error ?? "sandbox exec failed");
        }
        if (response.phase === "Succeeded" && response.result) {
          return {
            operationId: response.operation_id,
            settled: new ExecResult({
              operationId: response.operation_id,
              stdout: new Uint8Array(response.result.stdout),
              stderr: new Uint8Array(response.result.stderr),
              exitCode: response.result.exit_code,
              attestation: response.result.attestation ?? null,
            }),
          };
        }
        return { operationId: response.operation_id };
      },
      stream: async function* (operationId: string) {
        const streamWaitMs = waitMs > 0 ? waitMs : this.client.defaultWaitMs;
        const deadline = Date.now() + Math.max(options?.timeoutMs ?? 0, streamWaitMs, 60_000);
        while (true) {
          let terminal = false;
          for await (const event of this.client.streamNdjson<ExecStreamEvent>(
            `/v1/exec/${encodeURIComponent(operationId)}/stream?wait_ms=${streamWaitMs}`,
          )) {
            yield event;
            if (event.kind === "finished" || event.kind === "error") {
              terminal = true;
            }
          }
          if (terminal || Date.now() >= deadline) {
            return;
          }
          await new Promise((resolve) => setTimeout(resolve, 25));
        }
      }.bind(this),
      awaitResult: async (operationId: string) => {
        const deadline = Date.now() + Math.max(waitMs, 30_000);
        while (true) {
          const remaining = Math.max(0, deadline - Date.now());
          const pollWait = Math.min(remaining, this.client.defaultWaitMs);
          const status = await this.client.request<{
            operation_id: string;
            phase: string;
            error?: string | null;
            result?: {
              stdout: number[];
              stderr: number[];
              exit_code: number;
              error?: string | null;
              attestation?: SignedExecutionAttestation | null;
            } | null;
          }>("GET", `/v1/exec/${encodeURIComponent(operationId)}?wait_ms=${pollWait}`);
          if (status.phase === "Failed") {
            throw new Error(status.error ?? status.result?.error ?? "sandbox exec failed");
          }
          if (status.phase === "Succeeded" && status.result) {
            return new ExecResult({
              operationId,
              stdout: new Uint8Array(status.result.stdout),
              stderr: new Uint8Array(status.result.stderr),
              exitCode: status.result.exit_code,
              attestation: status.result.attestation ?? null,
            });
          }
          if (Date.now() >= deadline) {
            throw new Error(`timed out waiting for exec ${operationId}`);
          }
          await new Promise((resolve) => setTimeout(resolve, 25));
        }
      },
      signal: (operationId: string, signal: ExecSignal, sigOpts?: { waitMs?: number }) =>
        this.client.signalExec(operationId, signal, sigOpts),
    });
  }

  /** Sends a POSIX signal to an active exec operation running in this sandbox. */
  async signalExec(
    operationId: string,
    signal: ExecSignal = "SIGTERM",
    options?: { waitMs?: number },
  ): Promise<ExecSignalResult> {
    return this.client.signalExec(operationId, signal, options);
  }

  /** Pauses the sandbox, committing an incremental memory + disk checkpoint. */
  async pause(checkpointId?: string, timeoutMs = 30_000): Promise<Checkpoint> {
    const cpId = checkpointId ?? randomId("cp");
    const latest = await this.refresh();
    const paused = await this.client.command<OperationResponseView>({
      op: "pause",
      tenant: this.tenant,
      sandbox: this.id,
      expected_revision: latest.revision,
      idempotency_key: randomId("pause"),
      checkpoint_id: cpId,
    });
    const opResult = await this.client.waitForOperation(paused.operation_id, timeoutMs);
    if (opResult.phase === "Failed") {
      throw new Error(opResult.error ?? `pause failed for ${this.id}`);
    }
    this.#record = await this.client.waitForObservedState(this.tenant, this.id, "Paused", timeoutMs);
    return new Checkpoint({
      id: cpId,
      sourceSandbox: this.id,
      tenant: this.tenant,
      client: this.client,
      parent: this,
    });
  }

  /** Resumes a paused sandbox via UFFD lazy memory restore. */
  async resume(timeoutMs = 30_000): Promise<void> {
    const latest = await this.refresh();
    const resumed = await this.client.command<OperationResponseView>({
      op: "resume",
      tenant: this.tenant,
      sandbox: this.id,
      expected_revision: latest.revision,
      idempotency_key: randomId("resume"),
    });
    const opResult = await this.client.waitForOperation(resumed.operation_id, timeoutMs);
    if (opResult.phase === "Failed") {
      throw new Error(opResult.error ?? `resume failed for ${this.id}`);
    }
    this.#record = await this.client.waitForObservedState(
      this.tenant,
      this.id,
      "Running",
      timeoutMs,
    );
  }

  /**
   * Commits a durable incremental checkpoint and immediately resumes the sandbox
   * via UFFD so callers keep running while holding a {@link Checkpoint} for
   * fast CoW `fork()` or rollback.
   */
  async checkpoint(checkpointId?: string, timeoutMs = 30_000): Promise<Checkpoint> {
    const cp = await this.pause(checkpointId, timeoutMs);
    await this.resume(timeoutMs);
    return cp;
  }

  /** Lists all durable checkpoints recorded for this sandbox (newest first). */
  async listCheckpoints(): Promise<CheckpointRecordView[]> {
    return this.client.listCheckpoints({ tenant: this.tenant, sandbox: this.id });
  }

  /** Fetches metadata for one durable checkpoint belonging to this sandbox. */
  async getCheckpoint(checkpointId: string): Promise<CheckpointRecordView> {
    return this.client.getCheckpoint(this.id, checkpointId, { tenant: this.tenant });
  }

  /** Deletes one unpinned checkpoint of this sandbox and triggers CAS GC reclaim. */
  async deleteCheckpoint(
    checkpointId: string,
    options?: { waitMs?: number },
  ): Promise<DeleteCheckpointResult> {
    return this.client.deleteCheckpoint(this.id, checkpointId, {
      tenant: this.tenant,
      waitMs: options?.waitMs,
    });
  }

  /**
   * Restores or rolls back this sandbox to a specific historical `checkpointId`
   * (or to its latest checkpoint when omitted).
   */
  async restore(
    checkpointId?: string,
    options?: RestoreOptions,
  ): Promise<SandboxRecordView> {
    const timeoutMs = options?.timeoutMs ?? 30_000;
    const latest = await this.refresh();
    const resizing =
      options?.vcpuCount !== undefined ||
      options?.memoryMib !== undefined ||
      options?.diskSizeMib !== undefined;
    const targetNode =
      options?.nodeId ??
      (options?.restoreMode === "disk" || options?.restoreMode === "auto" || resizing
        ? "auto"
        : (latest.assigned_node ?? (await this.client.selectHealthyNode())));
    const restored = await this.client.command<OperationResponseView>({
      op: "restore",
      tenant: this.tenant,
      sandbox: this.id,
      node_id: targetNode,
      expected_revision: latest.revision,
      idempotency_key: randomId("restore"),
      ...(checkpointId ? { checkpoint_id: checkpointId } : {}),
      ...(options?.restoreMode ? { restore_mode: options.restoreMode } : {}),
      ...(options?.vcpuCount !== undefined ? { vcpu_count: options.vcpuCount } : {}),
      ...(options?.memoryMib !== undefined ? { memory_mib: options.memoryMib } : {}),
      ...(options?.diskSizeMib !== undefined ? { disk_size_mib: options.diskSizeMib } : {}),
      ...(options?.policyOverride ? { policy_override: options.policyOverride } : {}),
    });
    const opResult = await this.client.waitForOperation(restored.operation_id, timeoutMs);
    if (opResult.phase === "Failed") {
      throw new Error(opResult.error ?? `restore failed for ${this.id}`);
    }
    this.#record = await this.client.waitForObservedState(
      this.tenant,
      this.id,
      "Running",
      timeoutMs,
    );
    return this.#record;
  }

  /**
   * Forks an independent copy-on-write child sandbox.
   *
   * When `checkpointId` is omitted on a live `Running` sandbox, invokes the
   * server-side 1-step live fork (`POST /v1/sandboxes/{id}/fork`) with
   * automatic zero-orphan ephemeral checkpoint reclamation.
   */
  async fork(options?: ForkOptions): Promise<Sandbox> {
    if (!options?.checkpointId || options?.live === true) {
      const [child] = await this.forkMany(1, options);
      return child;
    }
    const childId = options?.sandboxId ?? randomId("fork");
    const childTenant = options?.tenant ?? this.tenant;
    const timeoutMs = options?.readyTimeoutMs ?? 30_000;
    const parentState = await this.refresh();
    const resizing =
      options?.vcpuCount !== undefined ||
      options?.memoryMib !== undefined ||
      options?.diskSizeMib !== undefined;
    const targetNode =
      options?.nodeId ??
      (options?.restoreMode === "disk" || options?.restoreMode === "auto" || resizing
        ? "auto"
        : (parentState.assigned_node ?? (await this.client.selectHealthyNode())));
    const policyOverride = options?.policyOverride
      ? buildPolicyWire(options.policyOverride)
      : undefined;
    const forked = await this.client.command<OperationResponseView>({
      op: "fork",
      source_tenant: this.tenant,
      source_sandbox: this.id,
      child_tenant: childTenant,
      child_sandbox: childId,
      checkpoint_id: options.checkpointId,
      idempotency_key: randomId("fork"),
      now_unix_ms: Date.now(),
      ...(policyOverride ? { policy_override: policyOverride } : {}),
      ...(options?.restoreMode ? { restore_mode: options.restoreMode } : {}),
      ...(options?.vcpuCount !== undefined ? { vcpu_count: options.vcpuCount } : {}),
      ...(options?.memoryMib !== undefined ? { memory_mib: options.memoryMib } : {}),
      ...(options?.diskSizeMib !== undefined ? { disk_size_mib: options.diskSizeMib } : {}),
    });
    const assigned = await this.client.command<OperationResponseView>({
      op: "assign",
      tenant: childTenant,
      sandbox: childId,
      node_id: targetNode,
      expected_revision: forked.sandbox.revision,
      idempotency_key: randomId("assign"),
    });
    const opResult = await this.client.waitForOperation(assigned.operation_id, timeoutMs);
    if (opResult.phase === "Failed") {
      throw new Error(opResult.error ?? `fork assign failed for ${childId}`);
    }
    const running = await this.client.waitForObservedState(
      childTenant,
      childId,
      "Running",
      timeoutMs,
    );
    return Sandbox.fromRecord(this.client, running);
  }

  /**
   * Atomically live-forks `count` independent copy-on-write child sandboxes
   * in a single server-side request (`POST /v1/sandboxes/{id}/fork`).
   */
  async forkMany(count: number, options?: ForkOptions): Promise<Sandbox[]> {
    if (!Number.isInteger(count) || count < 1) {
      throw new RangeError("count must be a positive integer");
    }
    const childTenant = options?.tenant ?? this.tenant;
    const timeoutMs = options?.readyTimeoutMs ?? 30_000;
    const policyOverride = options?.policyOverride
      ? buildPolicyWire(options.policyOverride)
      : undefined;
    const body: Record<string, unknown> = {
      tenant: this.tenant,
      child_tenant: childTenant,
      count,
      idempotency_key: randomId("fork"),
      now_unix_ms: Date.now(),
      assign: true,
      wait_ms: timeoutMs,
      ...(options?.sandboxId ? { child_sandbox: options.sandboxId } : {}),
      ...(options?.checkpointId ? { checkpoint_id: options.checkpointId } : {}),
      ...(options?.nodeId ? { node_id: options.nodeId } : {}),
      ...(options?.live !== undefined ? { live: options.live } : {}),
      ...(policyOverride ? { policy_override: policyOverride } : {}),
      ...(options?.restoreMode ? { restore_mode: options.restoreMode } : {}),
      ...(options?.vcpuCount !== undefined ? { vcpu_count: options.vcpuCount } : {}),
      ...(options?.memoryMib !== undefined ? { memory_mib: options.memoryMib } : {}),
      ...(options?.diskSizeMib !== undefined ? { disk_size_mib: options.diskSizeMib } : {}),
    };
    const resp = await this.client.request<{
      sandbox?: SandboxRecordView;
      sandboxes?: SandboxRecordView[];
    }>(
      "POST",
      `/v1/sandboxes/${encodeURIComponent(this.id)}/fork?tenant=${encodeURIComponent(this.tenant)}`,
      body,
    );
    const records = resp.sandboxes ?? (resp.sandbox ? [resp.sandbox] : []);
    const out: Sandbox[] = [];
    for (const rec of records) {
      const running =
        rec.observed === "Running"
          ? rec
          : await this.client.waitForObservedState(
              rec.tenant ?? childTenant,
              rec.sandbox,
              "Running",
              timeoutMs,
            );
      out.push(Sandbox.fromRecord(this.client, running));
    }
    return out;
  }

  /**
   * Runs `fn` inside a time-travel sandbox transaction:
   * - Takes a lightweight incremental checkpoint before entering `fn`.
   * - If `fn` throws, restores the sandbox back to the pre-transaction full-memory
   *   and disk state on the assigned node before rethrowing.
   */
  async transaction<T>(fn: (sandbox: Sandbox) => Promise<T>): Promise<T> {
    const savepoint = await this.checkpoint(randomId("tx"));
    try {
      return await fn(this);
    } catch (error) {
      const latest = await this.refresh();
      const targetNode = latest.assigned_node ?? (await this.client.selectHealthyNode());
      if (latest.observed === "Running") {
        // Destroy dirty runtime state WITHOUT overwriting `record.checkpoint`
        // so `op: "restore"` rolls back cleanly to the pre-transaction savepoint.
        const destroyed = await this.client.command<OperationResponseView>({
          op: "destroy",
          tenant: this.tenant,
          sandbox: this.id,
          expected_revision: latest.revision,
          idempotency_key: randomId("tx-discard"),
        });
        await this.client.waitForOperation(destroyed.operation_id, 30_000);
        await this.client.waitForObservedState(this.tenant, this.id, "Stopped", 30_000);
      }
      const restored = await this.client.command<OperationResponseView>({
        op: "restore",
        tenant: this.tenant,
        sandbox: this.id,
        node_id: targetNode,
        checkpoint_id: savepoint.id,
        expected_revision: (await this.refresh()).revision,
        idempotency_key: randomId("tx-rollback"),
      });
      await this.client.waitForOperation(restored.operation_id, 30_000);
      this.#record = await this.client.waitForObservedState(this.tenant, this.id, "Running", 30_000);
      throw error;
    }
  }

  async renewLease(extensionMs: number): Promise<SandboxRecordView> {
    const latest = await this.refresh();
    const renewed = await this.client.command<OperationResponseView>({
      op: "renew_lease",
      tenant: this.tenant,
      sandbox: this.id,
      expected_revision: latest.revision,
      extension_ms: extensionMs,
      now_unix_ms: Date.now(),
    });
    this.#record = renewed.sandbox;
    return this.#record;
  }

  async audit(): Promise<AuditEventView[]> {
    const all = await this.client.auditEvents();
    return all.filter((event) => event.sandbox === this.id && event.tenant === this.tenant);
  }

  /**
   * Mints a host-isolated preview URL for a guest TCP/HTTP/WebSocket port
   * routed through `mabox-edge-proxy` -> Firecracker `vsock:1026`.
   */
  async getPreviewUrl(port: number, options?: PreviewUrlOptions): Promise<PreviewUrlView> {
    return this.client.createPreviewUrl(this.id, port, {
      ...options,
      tenant: options?.tenant ?? this.tenant,
    });
  }

  /**
   * Convenience helper returning a host-isolated preview URL for a browser
   * desktop stream (noVNC / KasmVNC, default guest port `6080`, path `"/vnc.html"`).
   */
  async getVncUrl(
    options?: PreviewUrlOptions & { port?: number },
  ): Promise<PreviewUrlView> {
    const port = options?.port ?? 6080;
    return this.getPreviewUrl(port, {
      path: "/vnc.html",
      ...options,
    });
  }

  async destroy(timeoutMs = 30_000): Promise<void> {
    if (this.#destroyed) {
      return;
    }
    this.#destroyed = true;
    const latest = await this.refresh();
    if (latest.observed === "Stopped") {
      return;
    }
    const destroyed = await this.client.command<OperationResponseView>({
      op: "destroy",
      tenant: this.tenant,
      sandbox: this.id,
      expected_revision: latest.revision,
      idempotency_key: randomId("destroy"),
    });
    await this.client.waitForOperation(destroyed.operation_id, timeoutMs);
    this.#record = await this.client.waitForObservedState(
      this.tenant,
      this.id,
      "Stopped",
      timeoutMs,
    );
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.destroy();
  }

  /**
   * Builds the WebSocket URL for a live bidirectional interactive PTY session
   * over `mabox-edge-proxy` (`GET /_mabox/agent/{sandbox}/pty`).
   */
  getPtyUrl(options?: PtyUrlOptions): string {
    if (!this.client.edgeEndpoint) {
      throw new Error("getPtyUrl requires edgeEndpoint to be configured on MaboxClient");
    }
    const wsBase = this.client.edgeEndpoint.replace(/^http:\/\//i, "ws://").replace(/^https:\/\//i, "wss://");
    const params = new URLSearchParams();
    if (options?.program) {
      params.set("program", options.program);
    }
    for (const arg of options?.args ?? []) {
      params.append("arg", arg);
    }
    if (options?.cwd) {
      params.set("cwd", options.cwd);
    }
    if (options?.mode) {
      params.set("mode", options.mode);
    }
    const qs = params.toString();
    const path = `/_mabox/agent/${encodeURIComponent(this.id)}/pty`;
    return qs.length > 0 ? `${wsBase}${path}?${qs}` : `${wsBase}${path}`;
  }

  /**
   * Builds the WebSocket URL for a clean 3-pipe binary stdio session over
   * `mabox-edge-proxy` (`GET /_mabox/agent/{sandbox}/stdio`, ADR-020).
   */
  getStdioUrl(options: StdioUrlOptions): string {
    if (!this.client.edgeEndpoint) {
      throw new Error("getStdioUrl requires edgeEndpoint to be configured on MaboxClient");
    }
    if (!options.program || options.program.trim().length === 0) {
      throw new Error("getStdioUrl requires a non-empty program");
    }
    const wsBase = this.client.edgeEndpoint.replace(/^http:\/\//i, "ws://").replace(/^https:\/\//i, "wss://");
    const params = new URLSearchParams();
    params.set("program", options.program);
    for (const arg of options.args ?? []) {
      params.append("arg", arg);
    }
    if (options.cwd) {
      params.set("cwd", options.cwd);
    }
    if (options.env) {
      for (const [k, v] of Object.entries(options.env)) {
        params.append("env", `${k}=${v}`);
      }
    }
    const path = `/_mabox/agent/${encodeURIComponent(this.id)}/stdio`;
    return `${wsBase}${path}?${params.toString()}`;
  }

  /**
   * Exports standard JSON-Schema tool descriptors + executable handlers ready
   * for LLM/MCP agent loops (`exec`, `read_file`, `write_file`, `list_dir`,
   * `checkpoint`).
   */
  asTools(): AgentToolDefinition[] {
    return [
      {
        name: "sandbox_exec",
        description: "Run a shell command inside the isolated Firecracker sandbox.",
        inputSchema: {
          type: "object",
          properties: {
            command: { type: "string", description: "Shell command to run" },
            cwd: { type: "string", description: "Optional working directory" },
            timeoutMs: { type: "integer", description: "Optional timeout in milliseconds" },
          },
          required: ["command"],
        },
        execute: async (input) => {
          const res = await this.exec(String(input.command), {
            cwd: typeof input.cwd === "string" ? input.cwd : undefined,
            timeoutMs: typeof input.timeoutMs === "number" ? input.timeoutMs : undefined,
          });
          return {
            exitCode: res.exitCode,
            stdout: res.text(),
            stderr: res.stderrText(),
          };
        },
      },
      {
        name: "sandbox_read_file",
        description: "Read a UTF-8 file from the sandbox filesystem.",
        inputSchema: {
          type: "object",
          properties: { path: { type: "string", description: "Absolute path inside sandbox" } },
          required: ["path"],
        },
        execute: async (input) => ({
          content: await this.fs.readText(String(input.path)),
        }),
      },
      {
        name: "sandbox_write_file",
        description: "Write UTF-8 text to a file in the sandbox filesystem.",
        inputSchema: {
          type: "object",
          properties: {
            path: { type: "string", description: "Absolute path inside sandbox" },
            content: { type: "string", description: "File contents" },
            createParents: { type: "boolean", description: "Create missing parent directories" },
          },
          required: ["path", "content"],
        },
        execute: async (input) => {
          await this.fs.writeFile(String(input.path), String(input.content), {
            createParents: Boolean(input.createParents ?? true),
          });
          return { ok: true };
        },
      },
      {
        name: "sandbox_list_dir",
        description: "List entries inside a sandbox directory.",
        inputSchema: {
          type: "object",
          properties: { path: { type: "string", description: "Absolute directory path" } },
          required: ["path"],
        },
        execute: async (input) => ({
          entries: await this.fs.listDir(String(input.path)),
        }),
      },
      {
        name: "sandbox_checkpoint",
        description: "Take a fast incremental memory+disk checkpoint of the current sandbox state.",
        inputSchema: {
          type: "object",
          properties: { id: { type: "string", description: "Optional checkpoint identifier" } },
        },
        execute: async (input) => {
          const cp = await this.checkpoint(typeof input.id === "string" ? input.id : undefined);
          return { checkpointId: cp.id, sourceSandbox: cp.sourceSandbox };
        },
      },
    ];
  }
}
