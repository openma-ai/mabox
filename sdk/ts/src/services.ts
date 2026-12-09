import type {
  IsolationClass,
  IsolationRequirementWire,
  SandboxPolicyWire,
} from "./policy.ts";

export type ServiceAuthMode = "public" | "bearer_token" | "hmac_preview";
export type ScaleToZeroMode = "pause" | "destroy";
export type ServiceRevisionStatus = "active" | "draining" | "inactive";
export type ReplicaHealthState = "starting" | "ready" | "draining" | "unhealthy";
export type PromoteMode = "isolate" | "service";
export type OutputRuntime = "workerd" | "wasmtime";
export type PromoteRouteTarget = "assets" | "entry";
export type SmokeCheckMode = "live_runtime_probe" | "static_contract_fallback";

export interface PromoteRouteWire {
  prefix: string;
  target: PromoteRouteTarget;
  cache_control?: string;
}

export interface OutputManifestView {
  version: number;
  runtime: OutputRuntime;
  bundle_root: string;
  entry: string;
  assets?: string | null;
  routes?: PromoteRouteWire[];
  compat_date?: string | null;
}

export interface SmokeCheckReportView {
  mode: SmokeCheckMode;
  passed: boolean;
  http_status?: number | null;
  duration_ms: number;
  detail: string;
}

export interface DistilledIsolateArtifactView {
  manifest: OutputManifestView;
  bundle_cas_digest: string;
  bundle_bytes: number;
  bundle_file_count: number;
  bundle_is_tar: boolean;
  assets_cas_digest?: string | null;
  assets_bytes: number;
  assets_file_count: number;
  stripped_os_files: number;
  smoke_check: SmokeCheckReportView;
}

export interface GoldenSnapshotRefView {
  source_sandbox: string;
  checkpoint_id: string;
}

export interface PromoteSandboxOptions {
  serviceId: string;
  mode?: PromoteMode;
  revisionId?: string;
  canaryPercent?: number;
  manifestPath?: string;
  workdir?: string;
  port?: number;
  domains?: string[];
  pool?: string;
  authMode?: ServiceAuthMode;
  minIsolation?: IsolationClass;
  policy?: SandboxPolicyWire;
  scaling?: ServiceScalingPolicyWire;
  checkpointId?: string;
  smokeTimeoutMs?: number;
  requireLiveSmoke?: boolean;
  waitMs?: number;
  tenant?: string;
}

export interface PromoteSandboxResultView {
  mode: PromoteMode;
  tenant: string;
  sandbox_id: string;
  template_id: string;
  service: ServiceRecordView;
  revision: ServiceRevisionView;
  distill?: DistilledIsolateArtifactView | null;
  checkpoint?: GoldenSnapshotRefView | null;
}

export interface ServiceScalingPolicyWire {
  min_replicas?: number;
  max_replicas?: number;
  target_concurrency?: number;
  hard_concurrency?: number;
  scale_to_zero_mode?: ScaleToZeroMode;
  scale_down_stabilization_window_ms?: number;
  cold_start_timeout_ms?: number;
  request_timeout_ms?: number;
}

export interface TrafficTargetWire {
  revision_id: string;
  weight: number;
}

export interface ServiceRecordView {
  tenant: string;
  service_id: string;
  pool?: string;
  domains?: string[];
  traffic?: TrafficTargetWire[];
  auth_mode?: ServiceAuthMode;
  default_isolation?: IsolationRequirementWire;
  route_version: number;
  created_unix_ms: number;
  updated_unix_ms: number;
}

export interface ServiceRevisionView {
  tenant: string;
  service_id: string;
  revision_id: string;
  template_id: string;
  port: number;
  spec: {
    image_ref: string;
    vcpu_count: number;
    memory_mib: number;
  };
  policy?: SandboxPolicyWire;
  scaling?: ServiceScalingPolicyWire;
  status: ServiceRevisionStatus;
  created_unix_ms: number;
}

export interface ServiceReplicaView {
  tenant: string;
  service_id: string;
  revision_id: string;
  sandbox_id: string;
  node_id?: string | null;
  isolation_class: IsolationClass;
  health_state: ReplicaHealthState;
  created_unix_ms: number;
  last_active_unix_ms: number;
}

export interface ServiceDetailView {
  service: ServiceRecordView;
  revisions: ServiceRevisionView[];
  replicas: ServiceReplicaView[];
}

export interface ServiceRouteSnapshotView {
  tenant: string;
  service_id: string;
  pool: string;
  host: string;
  route_version: number;
  auth_mode: ServiceAuthMode;
  traffic: TrafficTargetWire[];
  revisions: Array<{
    revision_id: string;
    port: number;
    target_concurrency: number;
    hard_concurrency: number;
    min_replicas: number;
    max_replicas: number;
    cold_start_timeout_ms: number;
    request_timeout_ms: number;
    replicas: Array<{
      sandbox_id: string;
      node_id?: string | null;
      isolation_class: IsolationClass;
      health_state: ReplicaHealthState;
      last_active_unix_ms: number;
    }>;
  }>;
}

export interface EdgeScaleDemandWire {
  edge_id: string;
  revision_id: string;
  inflight?: number;
  queued?: number;
  observed_unix_ms?: number;
}

export interface ScaleReconcileDecisionView {
  revision_id: string;
  active_edges: number;
  total_inflight: number;
  total_queued: number;
  total_demand: number;
  raw_desired_replicas: number;
  stabilized_desired_replicas: number;
  current_ready_replicas: number;
  current_active_replicas: number;
  scale_up_delta: number;
  drain_delta: number;
}

export interface ServiceRevisionInput {
  revisionId: string;
  templateId: string;
  port?: number;
  vcpuCount?: number;
  memoryMib?: number;
  imageRef?: string;
  policy?: SandboxPolicyWire;
  scaling?: ServiceScalingPolicyWire;
}

export interface ServiceDeployOptions {
  serviceId: string;
  tenant?: string;
  pool?: string;
  domains?: string[];
  traffic?: TrafficTargetWire[];
  authMode?: ServiceAuthMode;
  defaultIsolation?: IsolationRequirementWire;
  revision?: ServiceRevisionInput;
}

export interface ServiceReplicaUpsertInput {
  revisionId: string;
  sandboxId: string;
  nodeId?: string;
  isolationClass?: IsolationClass;
  healthState?: ReplicaHealthState;
}

export interface ServiceRequestTransport {
  readonly tenant: string;
  request<T>(method: "GET" | "POST" | "DELETE", path: string, body?: unknown): Promise<T>;
}

function serializeRevisionInput(rev: ServiceRevisionInput): Record<string, unknown> {
  return {
    revision_id: rev.revisionId,
    template_id: rev.templateId,
    ...(rev.port !== undefined ? { port: rev.port } : {}),
    ...(rev.vcpuCount !== undefined ? { vcpu_count: rev.vcpuCount } : {}),
    ...(rev.memoryMib !== undefined ? { memory_mib: rev.memoryMib } : {}),
    ...(rev.imageRef !== undefined ? { image_ref: rev.imageRef } : {}),
    ...(rev.policy !== undefined ? { policy: rev.policy } : {}),
    ...(rev.scaling !== undefined ? { scaling: rev.scaling } : {}),
  };
}

/**
 * Typed client for ADR-014 Serverless Services (`/v1/services*` and
 * `/v1/ingress/service-route`).
 */
export class ServicesClient {
  readonly #transport: ServiceRequestTransport;

  constructor(transport: ServiceRequestTransport) {
    this.#transport = transport;
  }

  /** Creates or updates a Serverless Service and optionally publishes an initial immutable revision. */
  async deploy(
    options: ServiceDeployOptions,
  ): Promise<{ service: ServiceRecordView; revision?: ServiceRevisionView | null }> {
    const body: Record<string, unknown> = {
      tenant: options.tenant ?? this.#transport.tenant,
      service_id: options.serviceId,
      ...(options.pool ? { pool: options.pool } : {}),
      ...(options.domains ? { domains: options.domains } : {}),
      ...(options.traffic ? { traffic: options.traffic } : {}),
      ...(options.authMode ? { auth_mode: options.authMode } : {}),
      ...(options.defaultIsolation ? { default_isolation: options.defaultIsolation } : {}),
      ...(options.revision ? { revision: serializeRevisionInput(options.revision) } : {}),
    };
    return this.#transport.request("POST", "/v1/services", body);
  }

  /** Lists Serverless Services for the configured or requested tenant. */
  async list(options?: { tenant?: string }): Promise<ServiceRecordView[]> {
    const tenant = options?.tenant ?? this.#transport.tenant;
    const qs = tenant ? `?tenant=${encodeURIComponent(tenant)}` : "";
    const res = await this.#transport.request<{ services: ServiceRecordView[] }>(
      "GET",
      `/v1/services${qs}`,
    );
    return res.services ?? [];
  }

  /** Fetches one Service together with its revisions and active replicas. */
  async get(serviceId: string, options?: { tenant?: string }): Promise<ServiceDetailView> {
    const tenant = options?.tenant ?? this.#transport.tenant;
    const qs = tenant ? `?tenant=${encodeURIComponent(tenant)}` : "";
    return this.#transport.request(
      "GET",
      `/v1/services/${encodeURIComponent(serviceId)}${qs}`,
    );
  }

  /** Publishes an immutable revision to an existing Serverless Service. */
  async publishRevision(
    serviceId: string,
    revision: ServiceRevisionInput,
    options?: { tenant?: string },
  ): Promise<ServiceRevisionView> {
    const body = {
      tenant: options?.tenant ?? this.#transport.tenant,
      ...serializeRevisionInput(revision),
    };
    return this.#transport.request(
      "POST",
      `/v1/services/${encodeURIComponent(serviceId)}/revisions`,
      body,
    );
  }

  /** Atomically updates weighted traffic splits across revisions (must sum to 100). */
  async setTraffic(
    serviceId: string,
    targets: TrafficTargetWire[],
    options?: { tenant?: string },
  ): Promise<ServiceRecordView> {
    return this.#transport.request(
      "POST",
      `/v1/services/${encodeURIComponent(serviceId)}/traffic`,
      {
        tenant: options?.tenant ?? this.#transport.tenant,
        traffic: targets,
      },
    );
  }

  /** Lists active and draining replicas backing a Serverless Service. */
  async replicas(
    serviceId: string,
    options?: { tenant?: string },
  ): Promise<ServiceReplicaView[]> {
    const tenant = options?.tenant ?? this.#transport.tenant;
    const qs = tenant ? `?tenant=${encodeURIComponent(tenant)}` : "";
    const res = await this.#transport.request<{ replicas: ServiceReplicaView[] }>(
      "GET",
      `/v1/services/${encodeURIComponent(serviceId)}/replicas${qs}`,
    );
    return res.replicas ?? [];
  }

  /** Registers or updates a replica health record for a Service revision. */
  async upsertReplica(
    serviceId: string,
    replica: ServiceReplicaUpsertInput,
    options?: { tenant?: string },
  ): Promise<ServiceReplicaView> {
    return this.#transport.request(
      "POST",
      `/v1/services/${encodeURIComponent(serviceId)}/replicas`,
      {
        tenant: options?.tenant ?? this.#transport.tenant,
        revision_id: replica.revisionId,
        sandbox_id: replica.sandboxId,
        ...(replica.nodeId !== undefined ? { node_id: replica.nodeId } : {}),
        ...(replica.isolationClass !== undefined ? { isolation_class: replica.isolationClass } : {}),
        ...(replica.healthState !== undefined ? { health_state: replica.healthState } : {}),
      },
    );
  }

  /** Reports Edge concurrency demand and triggers immediate scale-up reconciliation if needed. */
  async reportScaleDemand(
    serviceId: string,
    demand: EdgeScaleDemandWire,
    options?: { tenant?: string },
  ): Promise<ScaleReconcileDecisionView> {
    return this.#transport.request(
      "POST",
      `/v1/services/${encodeURIComponent(serviceId)}/scale-demand`,
      {
        tenant: options?.tenant ?? this.#transport.tenant,
        ...demand,
      },
    );
  }

  /** Resolves a public hostname into a versioned Edge Service route snapshot. */
  async resolveRoute(host: string): Promise<ServiceRouteSnapshotView> {
    return this.#transport.request(
      "GET",
      `/v1/ingress/service-route?host=${encodeURIComponent(host)}`,
    );
  }

  /** Deletes a Service together with its domain bindings, revisions, and replicas. */
  async delete(serviceId: string, options?: { tenant?: string }): Promise<ServiceRecordView> {
    const tenant = options?.tenant ?? this.#transport.tenant;
    const qs = tenant ? `?tenant=${encodeURIComponent(tenant)}` : "";
    return this.#transport.request(
      "DELETE",
      `/v1/services/${encodeURIComponent(serviceId)}${qs}`,
    );
  }

  /**
   * Promotes a sandbox to a Serverless Service (`POST /v1/sandboxes/{id}/promote`),
   * supporting both `mode: "isolate"` (L3 -> L0 distill via `.mabox/output/manifest.json`)
   * and `mode: "service"` (same-tier O(1) checkpoint promotion).
   */
  async promoteSandbox(
    sandboxId: string,
    options: PromoteSandboxOptions,
  ): Promise<PromoteSandboxResultView> {
    const body: Record<string, unknown> = {
      tenant: options.tenant ?? this.#transport.tenant,
      service_id: options.serviceId,
      ...(options.mode !== undefined ? { mode: options.mode } : {}),
      ...(options.revisionId !== undefined ? { revision_id: options.revisionId } : {}),
      ...(options.canaryPercent !== undefined ? { canary_percent: options.canaryPercent } : {}),
      ...(options.manifestPath !== undefined ? { manifest_path: options.manifestPath } : {}),
      ...(options.workdir !== undefined ? { workdir: options.workdir } : {}),
      ...(options.port !== undefined ? { port: options.port } : {}),
      ...(options.domains !== undefined ? { domains: options.domains } : {}),
      ...(options.pool !== undefined ? { pool: options.pool } : {}),
      ...(options.authMode !== undefined ? { auth_mode: options.authMode } : {}),
      ...(options.minIsolation !== undefined ? { min_isolation: options.minIsolation } : {}),
      ...(options.policy !== undefined ? { policy: options.policy } : {}),
      ...(options.scaling !== undefined ? { scaling: options.scaling } : {}),
      ...(options.checkpointId !== undefined ? { checkpoint_id: options.checkpointId } : {}),
      ...(options.smokeTimeoutMs !== undefined
        ? { smoke_timeout_ms: options.smokeTimeoutMs }
        : {}),
      ...(options.requireLiveSmoke !== undefined
        ? { require_live_smoke: options.requireLiveSmoke }
        : {}),
      ...(options.waitMs !== undefined ? { wait_ms: options.waitMs } : {}),
    };
    return this.#transport.request(
      "POST",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/promote`,
      body,
    );
  }
}
