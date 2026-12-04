import { getActiveConnectionSettings } from "./connection";
import { randomId } from "./format";
import type {
  ApiKeyRecordView,
  ApiKeyRole,
  AuditEvent,
  CheckpointRecord,
  ControlState,
  ControlVersionView,
  CreatedApiKeyView,
  EdgeInstanceView,
  ExecOperationView,
  ExecStatusView,
  ExecStreamEvent,
  MeteringReport,
  NodeCapacityView,
  OperationResponseView,
  PreviewUrlView,
  ReleaseManifest,
  RolloutRecord,
  RolloutStrategy,
  RuntimeProfileView,
  SandboxPolicy,
  SandboxRecordView,
  TemplateRecord,
  TemplateSpec,
  TenantQuotaView,
  VolumeRecord,
} from "./types";

export class MaboxApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "MaboxApiError";
    this.status = status;
  }
}

function resolveUrl(path: string): string {
  const { endpoint } = getActiveConnectionSettings();
  if (!endpoint) return path;
  return `${endpoint.replace(/\/+$/, "")}${path}`;
}

function buildHeaders(extra?: Record<string, string>): Record<string, string> {
  const { token } = getActiveConnectionSettings();
  const headers: Record<string, string> = {
    "content-type": "application/json",
    ...extra,
  };
  if (token) {
    headers.authorization = `Bearer ${token}`;
  }
  return headers;
}

export async function apiRequest<T>(
  method: "GET" | "POST" | "DELETE",
  path: string,
  body?: unknown,
  signal?: AbortSignal,
): Promise<T> {
  const response = await fetch(resolveUrl(path), {
    method,
    headers: buildHeaders(),
    signal,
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
    const message =
      parsed && typeof parsed === "object" && "error" in parsed
        ? String((parsed as { error: unknown }).error)
        : text || `${response.status} ${response.statusText}`;
    throw new MaboxApiError(response.status, message);
  }
  return parsed as T;
}

export async function* streamExecNdjson(
  operationId: string,
  waitMs = 30_000,
  signal?: AbortSignal,
): AsyncIterable<ExecStreamEvent> {
  const response = await fetch(
    resolveUrl(`/v1/exec/${encodeURIComponent(operationId)}/stream?wait_ms=${waitMs}`),
    {
      method: "GET",
      headers: buildHeaders({ accept: "application/x-ndjson" }),
      signal,
    },
  );
  if (!response.ok || !response.body) {
    const text = await response.text().catch(() => response.statusText);
    throw new MaboxApiError(response.status, text || "stream failed");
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
          yield JSON.parse(trimmed) as ExecStreamEvent;
        }
      }
    }
    carry += decoder.decode();
    if (carry.trim().length > 0) {
      yield JSON.parse(carry.trim()) as ExecStreamEvent;
    }
  } finally {
    reader.releaseLock();
  }
}

export const maboxApi = {
  // Health & Version
  getHealthz: (signal?: AbortSignal) =>
    apiRequest<{ status: string }>("GET", "/healthz", undefined, signal),
  getReadyz: (signal?: AbortSignal) =>
    apiRequest<{ status: string; draining?: boolean }>("GET", "/readyz", undefined, signal),
  getVersion: (signal?: AbortSignal) =>
    apiRequest<ControlVersionView>("GET", "/v1/version", undefined, signal),

  // Cluster state & Nodes
  getState: (signal?: AbortSignal) =>
    apiRequest<ControlState>("GET", "/v1/state", undefined, signal),
  listNodes: async (signal?: AbortSignal) => {
    const res = await apiRequest<{ nodes: NodeCapacityView[] }>("GET", "/v1/nodes", undefined, signal);
    return res.nodes;
  },
  listEdges: async (pool?: string, signal?: AbortSignal) => {
    const qs = pool ? `?pool=${encodeURIComponent(pool)}` : "";
    const res = await apiRequest<{ edges: EdgeInstanceView[] }>("GET", `/v1/edges${qs}`, undefined, signal);
    return res.edges;
  },
  cordonNode: (nodeId: string, reason?: string) =>
    apiRequest<NodeCapacityView>("POST", `/v1/nodes/${encodeURIComponent(nodeId)}/cordon`, {
      ...(reason ? { reason } : {}),
    }),
  uncordonNode: (nodeId: string) =>
    apiRequest<NodeCapacityView>("POST", `/v1/nodes/${encodeURIComponent(nodeId)}/uncordon`, {}),
  drainNode: (nodeId: string, opts?: { reason?: string; deadlineMs?: number; dryRun?: boolean }) =>
    apiRequest<{ node: NodeCapacityView; drain_report: unknown }>(
      "POST",
      `/v1/nodes/${encodeURIComponent(nodeId)}/drain`,
      {
        ...(opts?.reason ? { reason: opts.reason } : {}),
        ...(opts?.deadlineMs ? { deadline_ms: opts.deadlineMs } : {}),
        dry_run: opts?.dryRun ?? false,
      },
    ),
  defragNodes: (dryRun: boolean) =>
    apiRequest<{
      planned: unknown[];
      paused_operations: string[];
      restored_operations: string[];
      drained_nodes: string[];
    }>("POST", "/v1/nodes/defrag", { dry_run: dryRun }),
  rebalanceNodes: (dryRun: boolean) =>
    apiRequest<{
      planned: unknown[];
      paused_operations: string[];
      restored_operations: string[];
      overcommitted_nodes: string[];
      preempting_nodes: string[];
    }>("POST", "/v1/nodes/rebalance", { dry_run: dryRun }),
  claimPending: () =>
    apiRequest<{ assigned: unknown[] }>("POST", "/v1/nodes/claim-pending", {}),
  reconcileAutoscaler: (dryRun: boolean) =>
    apiRequest<Record<string, unknown>>("POST", "/v1/autoscaler/reconcile", { dry_run: dryRun }),

  // Sandboxes & Commands
  command: <T = OperationResponseView>(payload: Record<string, unknown>) =>
    apiRequest<T>("POST", "/v1/command", payload),

  getSandbox: (tenant: string, sandbox: string) =>
    apiRequest<SandboxRecordView>("POST", "/v1/command", {
      op: "get",
      tenant,
      sandbox,
    }),

  createSandbox: async (input: {
    tenant?: string;
    sandbox?: string;
    imageRef: string;
    vcpuCount: number;
    memoryMib: number;
    hardTtlMs?: number;
    leaseTtlMs?: number;
    renewalWindowMs?: number;
    profile?: string;
    template?: string;
    pool?: string;
    policy?: SandboxPolicy;
    autoAssign?: boolean;
    nodeId?: string;
    queueIfUnavailable?: boolean;
  }) => {
    const now = Date.now();
    const created = await apiRequest<OperationResponseView>("POST", "/v1/command", {
      op: "create",
      ...(input.tenant ? { tenant: input.tenant } : {}),
      ...(input.sandbox ? { sandbox: input.sandbox } : {}),
      spec: {
        image_ref: input.imageRef || "/rootfs.ext4",
        vcpu_count: input.vcpuCount,
        memory_mib: input.memoryMib,
        hard_ttl_ms: input.hardTtlMs ?? 3_600_000,
        lease_ttl_ms: input.leaseTtlMs ?? 1_800_000,
        renewal_window_ms: input.renewalWindowMs ?? 300_000,
      },
      policy: input.policy ?? {},
      ...(input.profile ? { profile: input.profile } : {}),
      ...(input.template ? { template: input.template } : {}),
      ...(input.pool ? { pool: input.pool } : {}),
      idempotency_key: randomId("create"),
      now_unix_ms: now,
    });

    if (input.autoAssign !== false) {
      await apiRequest<OperationResponseView>("POST", "/v1/command", {
        op: "assign",
        tenant: created.sandbox.tenant,
        sandbox: created.sandbox.sandbox,
        node_id: input.nodeId || "auto",
        expected_revision: created.sandbox.revision,
        idempotency_key: randomId("assign"),
        queue_if_unavailable: input.queueIfUnavailable ?? true,
      });
    }
    return created;
  },

  pauseSandbox: (tenant: string, sandbox: string, revision: number, checkpointId?: string) =>
    apiRequest<OperationResponseView>("POST", "/v1/command", {
      op: "pause",
      tenant,
      sandbox,
      expected_revision: revision,
      idempotency_key: randomId("pause"),
      checkpoint_id: checkpointId || randomId("cp"),
    }),

  snapshotSandbox: (tenant: string, sandbox: string, revision: number, checkpointId?: string) =>
    apiRequest<OperationResponseView>("POST", "/v1/command", {
      op: "snapshot",
      tenant,
      sandbox,
      expected_revision: revision,
      idempotency_key: randomId("snap"),
      checkpoint_id: checkpointId || randomId("cp"),
    }),

  resumeSandbox: (tenant: string, sandbox: string, revision: number) =>
    apiRequest<OperationResponseView>("POST", "/v1/command", {
      op: "resume",
      tenant,
      sandbox,
      expected_revision: revision,
      idempotency_key: randomId("resume"),
    }),

  restoreSandbox: (
    tenant: string,
    sandbox: string,
    revision: number,
    nodeId: string,
    checkpointId?: string,
  ) =>
    apiRequest<OperationResponseView>("POST", "/v1/command", {
      op: "restore",
      tenant,
      sandbox,
      node_id: nodeId || "auto",
      expected_revision: revision,
      idempotency_key: randomId("restore"),
      ...(checkpointId ? { checkpoint_id: checkpointId } : {}),
    }),

  renewLease: (tenant: string, sandbox: string, revision: number, extensionMs = 1_800_000) =>
    apiRequest<OperationResponseView>("POST", "/v1/command", {
      op: "renew_lease",
      tenant,
      sandbox,
      expected_revision: revision,
      extension_ms: extensionMs,
      now_unix_ms: Date.now(),
    }),

  forkSandbox: async (input: {
    sourceTenant: string;
    sourceSandbox: string;
    childTenant?: string;
    childSandbox?: string;
    checkpointId?: string;
    autoAssign?: boolean;
    nodeId?: string;
  }) => {
    const forked = await apiRequest<OperationResponseView>("POST", "/v1/command", {
      op: "fork",
      source_tenant: input.sourceTenant,
      source_sandbox: input.sourceSandbox,
      ...(input.childTenant ? { child_tenant: input.childTenant } : {}),
      ...(input.childSandbox ? { child_sandbox: input.childSandbox } : {}),
      idempotency_key: randomId("fork"),
      now_unix_ms: Date.now(),
      ...(input.checkpointId ? { checkpoint_id: input.checkpointId } : {}),
    });
    if (input.autoAssign !== false) {
      await apiRequest<OperationResponseView>("POST", "/v1/command", {
        op: "assign",
        tenant: forked.sandbox.tenant,
        sandbox: forked.sandbox.sandbox,
        node_id: input.nodeId || "auto",
        expected_revision: forked.sandbox.revision,
        idempotency_key: randomId("assign"),
        queue_if_unavailable: true,
      });
    }
    return forked;
  },

  destroySandbox: (tenant: string, sandbox: string, revision: number) =>
    apiRequest<OperationResponseView>("POST", "/v1/command", {
      op: "destroy",
      tenant,
      sandbox,
      expected_revision: revision,
      idempotency_key: randomId("destroy"),
    }),

  execInSandbox: (input: {
    tenant: string;
    sandbox: string;
    revision: number;
    program: string;
    args: string[];
    cwd?: string;
    env?: Record<string, string>;
    timeoutMs?: number;
    waitMs?: number;
  }) =>
    apiRequest<ExecOperationView>("POST", "/v1/exec", {
      tenant: input.tenant,
      sandbox: input.sandbox,
      expected_revision: input.revision,
      idempotency_key: randomId("exec"),
      request_id: Math.floor(Date.now() % 1_000_000_000) + Math.floor(Math.random() * 1_000),
      program: input.program,
      args: input.args,
      cwd: input.cwd || null,
      env: input.env ?? {},
      ...(input.timeoutMs ? { timeout_ms: input.timeoutMs } : {}),
      ...(input.waitMs !== undefined ? { wait_ms: input.waitMs } : {}),
    }),

  getExecStatus: (operationId: string, waitMs = 0) =>
    apiRequest<ExecStatusView>(
      "GET",
      `/v1/exec/${encodeURIComponent(operationId)}${waitMs > 0 ? `?wait_ms=${waitMs}` : ""}`,
    ),

  createPreviewUrl: (input: {
    tenant: string;
    sandbox: string;
    port: number;
    path?: string;
    scheme?: "https" | "http" | "wss" | "ws";
    ttlSecs?: number;
  }) =>
    apiRequest<PreviewUrlView>("POST", "/v1/sandboxes/preview-url", {
      tenant: input.tenant,
      sandbox: input.sandbox,
      port: input.port,
      ...(input.path ? { path: input.path } : {}),
      ...(input.scheme ? { scheme: input.scheme } : {}),
      ...(input.ttlSecs ? { ttl_secs: input.ttlSecs } : {}),
    }),

  // Profiles
  listProfiles: async (signal?: AbortSignal) => {
    const res = await apiRequest<{ profiles: RuntimeProfileView[] }>("GET", "/v1/profiles", undefined, signal);
    return res.profiles;
  },

  // Templates
  listTemplates: async (tenant?: string, signal?: AbortSignal) => {
    const qs = tenant ? `?tenant=${encodeURIComponent(tenant)}` : "";
    const res = await apiRequest<{ templates: TemplateRecord[] }>("GET", `/v1/templates${qs}`, undefined, signal);
    return res.templates;
  },
  getTemplate: (tenant: string, idOrAlias: string, signal?: AbortSignal) =>
    apiRequest<TemplateRecord>(
      "GET",
      `/v1/templates/${encodeURIComponent(idOrAlias)}?tenant=${encodeURIComponent(tenant)}`,
      undefined,
      signal,
    ),
  createTemplate: (input: {
    tenant: string;
    templateId: string;
    alias?: string;
    spec: TemplateSpec;
    build?: boolean;
  }) =>
    apiRequest<TemplateRecord>("POST", "/v1/templates", {
      tenant: input.tenant || "default",
      template_id: input.templateId,
      ...(input.alias ? { alias: input.alias } : {}),
      spec: input.spec,
      build: input.build ?? true,
    }),
  deleteTemplate: (tenant: string, idOrAlias: string) =>
    apiRequest<TemplateRecord>(
      "DELETE",
      `/v1/templates/${encodeURIComponent(idOrAlias)}?tenant=${encodeURIComponent(tenant)}`,
    ),

  // Checkpoints
  listCheckpoints: async (opts?: { tenant?: string; sandbox?: string }, signal?: AbortSignal) => {
    const params = new URLSearchParams();
    if (opts?.tenant) params.set("tenant", opts.tenant);
    if (opts?.sandbox) params.set("sandbox", opts.sandbox);
    const qs = params.toString() ? `?${params.toString()}` : "";
    const res = await apiRequest<{ checkpoints: CheckpointRecord[] }>(
      "GET",
      `/v1/checkpoints${qs}`,
      undefined,
      signal,
    );
    return res.checkpoints;
  },
  listSandboxCheckpoints: async (tenant: string, sandbox: string, signal?: AbortSignal) => {
    const res = await apiRequest<{ checkpoints: CheckpointRecord[] }>(
      "GET",
      `/v1/sandboxes/${encodeURIComponent(sandbox)}/checkpoints?tenant=${encodeURIComponent(tenant)}`,
      undefined,
      signal,
    );
    return res.checkpoints;
  },
  deleteCheckpoint: (tenant: string, sandbox: string, checkpointId: string) =>
    apiRequest<{ deleted: boolean; status: string; checkpoint: CheckpointRecord }>(
      "DELETE",
      `/v1/sandboxes/${encodeURIComponent(sandbox)}/checkpoints/${encodeURIComponent(checkpointId)}?tenant=${encodeURIComponent(tenant)}&wait_ms=3000`,
    ),

  // Volumes
  listVolumes: async (tenant?: string, signal?: AbortSignal) => {
    const qs = tenant ? `?tenant=${encodeURIComponent(tenant)}` : "";
    const res = await apiRequest<{ volumes: VolumeRecord[] }>("GET", `/v1/volumes${qs}`, undefined, signal);
    return res.volumes;
  },
  createVolume: (input: { tenant: string; volumeId: string; sizeMib: number; pool?: string }) =>
    apiRequest<VolumeRecord>("POST", "/v1/volumes", {
      tenant: input.tenant || "default",
      volume_id: input.volumeId,
      size_mib: input.sizeMib,
      pool: input.pool || "default",
    }),
  attachVolume: (input: {
    tenant: string;
    volumeId: string;
    sandbox: string;
    mountPath: string;
    readOnly?: boolean;
    ephemeral?: boolean;
    pool?: string;
  }) =>
    apiRequest<VolumeRecord>("POST", `/v1/volumes/${encodeURIComponent(input.volumeId)}/attach`, {
      tenant: input.tenant || "default",
      sandbox: input.sandbox,
      mount_path: input.mountPath,
      read_only: input.readOnly ?? false,
      ephemeral: input.ephemeral ?? false,
      pool: input.pool || "default",
    }),
  detachVolume: (input: { tenant: string; volumeId: string; sandbox: string }) =>
    apiRequest<VolumeRecord>("POST", `/v1/volumes/${encodeURIComponent(input.volumeId)}/detach`, {
      tenant: input.tenant || "default",
      sandbox: input.sandbox,
    }),
  deleteVolume: (tenant: string, volumeId: string) =>
    apiRequest<{ deleted: boolean; status: string; volume: VolumeRecord }>(
      "DELETE",
      `/v1/volumes/${encodeURIComponent(volumeId)}?tenant=${encodeURIComponent(tenant)}&wait_ms=3000`,
    ),

  // Releases & Rollouts
  listReleases: async (signal?: AbortSignal) => {
    const res = await apiRequest<{ releases: ReleaseManifest[] }>("GET", "/v1/releases", undefined, signal);
    return res.releases;
  },
  registerRelease: (manifest: ReleaseManifest) =>
    apiRequest<ReleaseManifest>("POST", "/v1/releases", manifest),
  listRollouts: async (pool?: string, signal?: AbortSignal) => {
    const qs = pool ? `?pool=${encodeURIComponent(pool)}` : "";
    const res = await apiRequest<{ rollouts: RolloutRecord[] }>("GET", `/v1/rollouts${qs}`, undefined, signal);
    return res.rollouts;
  },
  startRollout: (input: {
    rolloutId?: string;
    pool?: string;
    fromReleaseId?: string;
    targetReleaseId: string;
    strategy?: RolloutStrategy;
    autoPromote?: boolean;
    autoRollback?: boolean;
  }) =>
    apiRequest<RolloutRecord>("POST", "/v1/rollouts", {
      ...(input.rolloutId ? { rollout_id: input.rolloutId } : {}),
      pool: input.pool || "default",
      ...(input.fromReleaseId ? { from_release_id: input.fromReleaseId } : {}),
      target_release_id: input.targetReleaseId,
      strategy: input.strategy ?? "auto",
      auto_promote: input.autoPromote ?? false,
      auto_rollback: input.autoRollback ?? true,
    }),
  promoteRollout: (rolloutId: string, force = false) =>
    apiRequest<Record<string, unknown>>(
      "POST",
      `/v1/rollouts/${encodeURIComponent(rolloutId)}/promote`,
      { force },
    ),
  pauseRollout: (rolloutId: string) =>
    apiRequest<RolloutRecord>("POST", `/v1/rollouts/${encodeURIComponent(rolloutId)}/pause`, {}),
  resumeRollout: (rolloutId: string) =>
    apiRequest<RolloutRecord>("POST", `/v1/rollouts/${encodeURIComponent(rolloutId)}/resume`, {}),
  rollbackRollout: (rolloutId: string, reason?: string) =>
    apiRequest<Record<string, unknown>>(
      "POST",
      `/v1/rollouts/${encodeURIComponent(rolloutId)}/rollback`,
      { ...(reason ? { reason } : {}) },
    ),

  // Audit, Operations, Maintenance
  listAuditEvents: async (tenant?: string, signal?: AbortSignal) => {
    const qs = tenant ? `?tenant=${encodeURIComponent(tenant)}` : "";
    const res = await apiRequest<{ events: AuditEvent[] }>("GET", `/v1/audit${qs}`, undefined, signal);
    return res.events;
  },
  reconcileAutopause: () =>
    apiRequest<{ operations: unknown[] }>("POST", "/v1/autopause/reconcile", {
      now_unix_ms: Date.now(),
    }),
  reconcileLeases: () =>
    apiRequest<{ operations: unknown[] }>("POST", "/v1/leases/reconcile", {
      now_unix_ms: Date.now(),
    }),

  // Metering & Quotas
  getMetering: (tenant?: string, signal?: AbortSignal) => {
    const qs = tenant ? `?tenant=${encodeURIComponent(tenant)}` : "";
    return apiRequest<MeteringReport>("GET", `/v1/metering/usage${qs}`, undefined, signal);
  },
  getQuotas: (tenant?: string, signal?: AbortSignal) => {
    const qs = tenant ? `?tenant=${encodeURIComponent(tenant)}` : "";
    return apiRequest<TenantQuotaView>("GET", `/v1/quotas${qs}`, undefined, signal);
  },

  // API Keys
  listApiKeys: async (tenant?: string, signal?: AbortSignal) => {
    const qs = tenant ? `?tenant=${encodeURIComponent(tenant)}` : "";
    const res = await apiRequest<{ keys: ApiKeyRecordView[] }>("GET", `/v1/keys${qs}`, undefined, signal);
    return res.keys;
  },
  createApiKey: (input: {
    keyId?: string;
    tenant?: string;
    role: ApiKeyRole;
    description: string;
    expiresInSecs?: number;
  }) =>
    apiRequest<CreatedApiKeyView>("POST", "/v1/keys", {
      ...(input.keyId ? { key_id: input.keyId } : {}),
      ...(input.tenant ? { tenant: input.tenant } : {}),
      role: input.role,
      description: input.description,
      ...(input.expiresInSecs ? { expires_in_secs: input.expiresInSecs } : {}),
    }),
  revokeApiKey: (keyId: string) =>
    apiRequest<{ revoked: boolean; key: ApiKeyRecordView }>(
      "DELETE",
      `/v1/keys/${encodeURIComponent(keyId)}`,
    ),
};
