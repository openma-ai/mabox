import { normalizeCommand } from "./exec.ts";
import { MaboxClient, type MaboxClientOptions } from "./sandbox.ts";

export type TemplateStatus = "pending" | "building" | "ready" | "failed" | "deleting";

export type TemplateBuildStepWire =
  | {
      kind: "run";
      cmd: string;
      cwd?: string;
      env?: Record<string, string>;
    }
  | {
      kind: "env";
      vars: Record<string, string>;
    }
  | {
      kind: "workdir";
      path: string;
    }
  | {
      kind: "copy";
      dest: string;
      content_base64: string;
      mode?: number;
    }
  | {
      kind: "start_cmd";
      args: string[];
      cwd?: string;
    }
  | {
      kind: "ready_cmd";
      cmd: string;
      timeout_ms?: number;
    };

export interface TemplateOciMetadataView {
  env?: Record<string, string>;
  working_dir?: string | null;
  user?: string | null;
  entrypoint?: string[];
  cmd?: string[];
}

export interface TemplateSpecWire {
  base_image: string;
  base_template_id?: string;
  isolation_class?: string;
  steps?: TemplateBuildStepWire[];
  vcpu_count?: number;
  memory_mib?: number;
  disk_size_mib?: number;
  arch?: string;
  pool?: string;
  build_network_allowed_hosts?: string[];
  registry_auth_ref?: string;
  bake_snapshot?: boolean;
  profile?: string;
  auto_prewarm?: boolean;
  prewarm_replicas?: number;
}

export interface TemplatePrewarmOptions extends MaboxClientOptions {
  pool?: string;
  targetNodes?: number;
  allNodes?: boolean;
  includeMemory?: boolean;
  waitMs?: number;
}

export interface TemplatePrewarmView {
  tenant: string;
  template_id: string;
  pool: string;
  primary_affinity_key?: string | null;
  target_nodes: number;
  desired_auto_replicas: number;
  heat_launches_15m: number;
  total_pool_nodes: number;
  chbl_home_order: string[];
  already_warm_nodes: string[];
  dispatched_nodes: string[];
  warm_nodes: string[];
  pending_nodes: string[];
  ready: boolean;
}

export interface TemplateRecordView {
  tenant: string;
  template_id: string;
  alias?: string | null;
  version: number;
  status: TemplateStatus;
  base_template_id?: string | null;
  spec: TemplateSpecWire;
  resolved_oci_digest?: string | null;
  rootfs_digest?: string | null;
  golden_snapshot?: { source_sandbox: string; checkpoint_id: string } | null;
  init_path?: string | null;
  oci_metadata?: TemplateOciMetadataView;
  cache_key?: string | null;
  assigned_builder_node?: string | null;
  build_logs?: string[];
  error?: string | null;
  created_unix_ms: number;
  updated_unix_ms: number;
}

export interface TemplateBuildOptions extends MaboxClientOptions {
  /** Optional human-friendly alias usable in `Sandbox.create({ template: alias })`. */
  alias?: string;
  /** Maximum time to wait for build completion in milliseconds (default 600_000). */
  timeoutMs?: number;
  /** Whether to wait until `status` becomes `"ready"` or `"failed"` (default `true`). */
  wait?: boolean;
  /**
   * When `false`, registers a pre-built `ready` template directly instead of
   * dispatching a worker build (requires `rootfsDigest`, `goldenSnapshot`, or `cas://`).
   */
  build?: boolean;
  /** Optional parent `Ready` template ID (or alias) to CoW-fork incrementally from. */
  baseTemplateId?: string;
  rootfsDigest?: string;
  goldenSnapshot?: { source_sandbox: string; checkpoint_id: string };
}

/**
 * Fluent OCI-backed sandbox template builder.
 *
 * Pulls standard OCI images (`python:3.12-slim`, `node:22`, `ghcr.io/...`)
 * without Docker/BuildKit, executes build steps inside an isolated build microVM
 * with build-only egress allowlists, and bakes a CAS `ext4` rootfs + Golden
 * Snapshot for sub-50ms launches.
 *
 * Runtime sandbox policies (secrets, egress allowlists, mounts, TTLs) are never
 * inherited from build-time network settings.
 */
export class Template {
  readonly #baseImage: string;
  readonly #baseTemplateId?: string;
  readonly #isolationClass?: string;
  readonly #steps: TemplateBuildStepWire[];
  readonly #vcpuCount: number;
  readonly #memoryMib: number;
  readonly #diskSizeMib?: number;
  readonly #arch?: string;
  readonly #pool?: string;
  readonly #buildAllowedHosts: string[];
  readonly #registryAuthRef?: string;
  readonly #bakeSnapshot: boolean;
  readonly #profile?: string;
  readonly #autoPrewarm: boolean;
  readonly #prewarmReplicas?: number;

  private constructor(init: {
    baseImage: string;
    baseTemplateId?: string;
    isolationClass?: string;
    steps?: TemplateBuildStepWire[];
    vcpuCount?: number;
    memoryMib?: number;
    diskSizeMib?: number;
    arch?: string;
    pool?: string;
    buildAllowedHosts?: string[];
    registryAuthRef?: string;
    bakeSnapshot?: boolean;
    profile?: string;
    autoPrewarm?: boolean;
    prewarmReplicas?: number;
  }) {
    this.#baseImage = init.baseImage;
    this.#baseTemplateId = init.baseTemplateId;
    this.#isolationClass = init.isolationClass;
    this.#steps = init.steps ? [...init.steps] : [];
    this.#vcpuCount = init.vcpuCount ?? 1;
    this.#memoryMib = init.memoryMib ?? 512;
    this.#diskSizeMib = init.diskSizeMib;
    this.#arch = init.arch;
    this.#pool = init.pool;
    this.#buildAllowedHosts = init.buildAllowedHosts ? [...init.buildAllowedHosts] : [];
    this.#registryAuthRef = init.registryAuthRef;
    this.#bakeSnapshot = init.bakeSnapshot ?? true;
    this.#profile = init.profile;
    this.#autoPrewarm = init.autoPrewarm ?? false;
    this.#prewarmReplicas = init.prewarmReplicas;
  }

  /** Starts a template from any public/private OCI image or `cas://` / local `.ext4` rootfs. */
  static fromImage(image: string): Template {
    return new Template({ baseImage: image });
  }

  /** Starts an incremental template by CoW-forking from an existing `Ready` parent template. */
  static fromTemplate(baseTemplateId: string, options?: { baseImage?: string }): Template {
    return new Template({
      baseImage: options?.baseImage ?? "",
      baseTemplateId,
    });
  }

  #clone(overrides: Partial<ConstructorParameters<typeof Template>[0]>): Template {
    return new Template({
      baseImage: overrides.baseImage ?? this.#baseImage,
      baseTemplateId:
        "baseTemplateId" in overrides ? overrides.baseTemplateId : this.#baseTemplateId,
      isolationClass:
        "isolationClass" in overrides ? overrides.isolationClass : this.#isolationClass,
      steps: overrides.steps ?? this.#steps,
      vcpuCount: overrides.vcpuCount ?? this.#vcpuCount,
      memoryMib: overrides.memoryMib ?? this.#memoryMib,
      diskSizeMib: "diskSizeMib" in overrides ? overrides.diskSizeMib : this.#diskSizeMib,
      arch: "arch" in overrides ? overrides.arch : this.#arch,
      pool: "pool" in overrides ? overrides.pool : this.#pool,
      buildAllowedHosts: overrides.buildAllowedHosts ?? this.#buildAllowedHosts,
      registryAuthRef:
        "registryAuthRef" in overrides ? overrides.registryAuthRef : this.#registryAuthRef,
      bakeSnapshot: overrides.bakeSnapshot ?? this.#bakeSnapshot,
      profile: "profile" in overrides ? overrides.profile : this.#profile,
      autoPrewarm: overrides.autoPrewarm ?? this.#autoPrewarm,
      prewarmReplicas:
        "prewarmReplicas" in overrides ? overrides.prewarmReplicas : this.#prewarmReplicas,
    });
  }

  /** Executes a shell command inside the isolated build VM. */
  runCmd(cmd: string, options?: { cwd?: string; env?: Record<string, string> }): Template {
    const step: TemplateBuildStepWire = {
      kind: "run",
      cmd,
      ...(options?.cwd ? { cwd: options.cwd } : {}),
      ...(options?.env && Object.keys(options.env).length > 0 ? { env: { ...options.env } } : {}),
    };
    return this.#clone({ steps: [...this.#steps, step] });
  }

  /** Persists default environment variables onto the built template's runtime metadata. */
  env(vars: Record<string, string>): Template {
    return this.#clone({
      steps: [...this.#steps, { kind: "env", vars: { ...vars } }],
    });
  }

  /** Sets the default working directory for sandboxes launched from this template. */
  workdir(path: string): Template {
    return this.#clone({
      steps: [...this.#steps, { kind: "workdir", path }],
    });
  }

  /** Copies inline bytes or UTF-8 text into `dest` inside the template rootfs during build. */
  copy(dest: string, content: string | Uint8Array, options?: { mode?: number }): Template {
    const buf = typeof content === "string" ? Buffer.from(content, "utf8") : Buffer.from(content);
    const step: TemplateBuildStepWire = {
      kind: "copy",
      dest,
      content_base64: buf.toString("base64"),
      ...(options?.mode !== undefined ? { mode: options.mode } : {}),
    };
    return this.#clone({ steps: [...this.#steps, step] });
  }

  /** Launches a background process inside the build VM before taking the Golden Snapshot. */
  startCmd(
    command: string | readonly [string, ...string[]],
    options?: { cwd?: string },
  ): Template {
    const { program, args } = normalizeCommand(command);
    const step: TemplateBuildStepWire = {
      kind: "start_cmd",
      args: [program, ...args],
      ...(options?.cwd ? { cwd: options.cwd } : {}),
    };
    return this.#clone({ steps: [...this.#steps, step] });
  }

  /** Polls a shell command until exit code 0 before sealing the Golden Snapshot. */
  readyCmd(cmd: string, options?: { timeoutMs?: number }): Template {
    const step: TemplateBuildStepWire = {
      kind: "ready_cmd",
      cmd,
      ...(options?.timeoutMs !== undefined ? { timeout_ms: options.timeoutMs } : {}),
    };
    return this.#clone({ steps: [...this.#steps, step] });
  }

  /**
   * Adds build-time-only egress allowlist hostnames (e.g. `pypi.org`,
   * `registry.npmjs.org`). Never inherited by sandboxes launched from this template.
   */
  allowBuildHosts(hosts: string | readonly string[]): Template {
    const extra = typeof hosts === "string" ? [hosts] : [...hosts];
    return this.#clone({
      buildAllowedHosts: [...this.#buildAllowedHosts, ...extra],
    });
  }

  /** Sets a worker-side secret reference (`env://VAR` or `file:///path`) for private OCI pulls. */
  registryAuth(secretRef: string): Template {
    return this.#clone({ registryAuthRef: secretRef });
  }

  /** Configures build & default vCPU, memory, and optional ext4 rootfs size. */
  resources(opts: { vcpuCount?: number; memoryMib?: number; diskSizeMib?: number }): Template {
    return this.#clone({
      ...(opts.vcpuCount !== undefined ? { vcpuCount: opts.vcpuCount } : {}),
      ...(opts.memoryMib !== undefined ? { memoryMib: opts.memoryMib } : {}),
      ...(opts.diskSizeMib !== undefined ? { diskSizeMib: opts.diskSizeMib } : {}),
    });
  }

  /** Pins target Linux architecture (`"amd64"` or `"arm64"`). */
  arch(arch: "amd64" | "arm64"): Template {
    return this.#clone({ arch });
  }

  /** Pins the worker pool that builds and hosts this template. */
  pool(pool: string): Template {
    return this.#clone({ pool });
  }

  /** Attaches an optional workload trimming profile name to sandboxes created from this template. */
  profile(profile: string): Template {
    return this.#clone({ profile });
  }

  /** Builds and stores only the CAS `ext4` rootfs without baking a Golden Snapshot. */
  noSnapshot(): Template {
    return this.#clone({ bakeSnapshot: false });
  }

  /**
   * Configures automatic CHBL Home-node artifact pre-warming (zero warm VM RAM).
   */
  autoPrewarm(enabled = true, replicas?: number): Template {
    return this.#clone({
      autoPrewarm: enabled,
      ...(replicas !== undefined ? { prewarmReplicas: replicas } : {}),
    });
  }

  /** Configures incremental CoW baking from an existing `Ready` parent template ID or alias. */
  baseTemplate(baseTemplateId: string): Template {
    return this.#clone({ baseTemplateId });
  }

  /** Pins target isolation class (`"micro_vm"`, `"user_kernel"`, `"container"`, `"isolate"`). */
  isolationClass(isolationClass: string): Template {
    return this.#clone({ isolationClass });
  }

  /** Serializes the builder into the control-plane `TemplateSpec` wire format. */
  toSpec(): TemplateSpecWire {
    return {
      base_image: this.#baseImage,
      ...(this.#baseTemplateId ? { base_template_id: this.#baseTemplateId } : {}),
      ...(this.#isolationClass ? { isolation_class: this.#isolationClass } : {}),
      ...(this.#steps.length > 0 ? { steps: this.#steps } : {}),
      vcpu_count: this.#vcpuCount,
      memory_mib: this.#memoryMib,
      ...(this.#diskSizeMib !== undefined ? { disk_size_mib: this.#diskSizeMib } : {}),
      ...(this.#arch ? { arch: this.#arch } : {}),
      ...(this.#pool ? { pool: this.#pool } : {}),
      ...(this.#buildAllowedHosts.length > 0
        ? { build_network_allowed_hosts: this.#buildAllowedHosts }
        : {}),
      ...(this.#registryAuthRef ? { registry_auth_ref: this.#registryAuthRef } : {}),
      bake_snapshot: this.#bakeSnapshot,
      ...(this.#profile ? { profile: this.#profile } : {}),
      ...(this.#autoPrewarm ? { auto_prewarm: true } : {}),
      ...(this.#prewarmReplicas !== undefined ? { prewarm_replicas: this.#prewarmReplicas } : {}),
    };
  }

  /**
   * Submits the template to `POST /v1/templates` and (unless `wait: false`)
   * long-polls until the template reaches `"ready"` or `"failed"`.
   */
  async build(templateId: string, options: TemplateBuildOptions = {}): Promise<TemplateRecordView> {
    const client = new MaboxClient(options);
    const shouldBuild = options.build ?? true;
    const wait = options.wait ?? shouldBuild;
    const timeoutMs = options.timeoutMs ?? 600_000;
    const initialWait = wait ? Math.min(timeoutMs, client.defaultWaitMs) : 0;
    const postPath = initialWait > 0 ? `/v1/templates?wait_ms=${initialWait}` : "/v1/templates";

    const spec = this.toSpec();
    const resolvedBaseTemplateId = options.baseTemplateId ?? spec.base_template_id;
    if (
      options.baseTemplateId &&
      spec.base_template_id &&
      options.baseTemplateId !== spec.base_template_id
    ) {
      throw new Error(
        `conflicting baseTemplateId (${options.baseTemplateId} vs ${spec.base_template_id})`,
      );
    }
    if (resolvedBaseTemplateId) {
      spec.base_template_id = resolvedBaseTemplateId;
    }

    let record = await client.request<TemplateRecordView>("POST", postPath, {
      tenant: client.tenant,
      template_id: templateId,
      ...(options.alias ? { alias: options.alias } : {}),
      ...(resolvedBaseTemplateId ? { base_template_id: resolvedBaseTemplateId } : {}),
      spec,
      build: shouldBuild,
      ...(options.rootfsDigest ? { rootfs_digest: options.rootfsDigest } : {}),
      ...(options.goldenSnapshot ? { golden_snapshot: options.goldenSnapshot } : {}),
    });

    if (wait) {
      const deadline = Date.now() + timeoutMs;
      while (record.status === "pending" || record.status === "building") {
        const remaining = deadline - Date.now();
        if (remaining <= 0) {
          throw new Error(
            `timed out waiting for template ${templateId} build after ${timeoutMs}ms (status=${record.status})`,
          );
        }
        const pollWait = Math.min(remaining, client.defaultWaitMs);
        record = await client.request<TemplateRecordView>(
          "GET",
          `/v1/templates/${encodeURIComponent(templateId)}?tenant=${encodeURIComponent(client.tenant)}&wait_ms=${pollWait}`,
        );
      }
      if (record.status === "failed") {
        throw new Error(record.error ?? `template ${templateId} build failed`);
      }
    }

    return record;
  }

  /** Lists templates registered for the configured tenant. */
  static async list(options: MaboxClientOptions = {}): Promise<TemplateRecordView[]> {
    const client = new MaboxClient(options);
    const res = await client.request<{ templates: TemplateRecordView[] }>(
      "GET",
      `/v1/templates?tenant=${encodeURIComponent(client.tenant)}`,
    );
    return res.templates;
  }

  /** Fetches a single template by ID or alias (optionally long-polling via `waitMs`). */
  static async get(
    templateId: string,
    options: MaboxClientOptions & { waitMs?: number } = {},
  ): Promise<TemplateRecordView> {
    const client = new MaboxClient(options);
    const waitQuery = options.waitMs ? `&wait_ms=${options.waitMs}` : "";
    return client.request<TemplateRecordView>(
      "GET",
      `/v1/templates/${encodeURIComponent(templateId)}?tenant=${encodeURIComponent(client.tenant)}${waitQuery}`,
    );
  }

  /** Deletes a template by ID or alias. */
  static async delete(
    templateId: string,
    options: MaboxClientOptions = {},
  ): Promise<TemplateRecordView> {
    const client = new MaboxClient(options);
    return client.request<TemplateRecordView>(
      "DELETE",
      `/v1/templates/${encodeURIComponent(templateId)}?tenant=${encodeURIComponent(client.tenant)}`,
    );
  }

  /**
   * Explicitly pre-warms a template's base rootfs and Golden Snapshot onto the
   * top CHBL Home nodes in its pool (zero warm VM RAM overhead).
   */
  static async prewarm(
    templateId: string,
    options: TemplatePrewarmOptions = {},
  ): Promise<TemplatePrewarmView> {
    const client = new MaboxClient(options);
    const waitQuery = options.waitMs ? `&wait_ms=${options.waitMs}` : "";
    return client.request<TemplatePrewarmView>(
      "POST",
      `/v1/templates/${encodeURIComponent(templateId)}/prewarm?tenant=${encodeURIComponent(client.tenant)}${waitQuery}`,
      {
        tenant: client.tenant,
        ...(options.pool ? { pool: options.pool } : {}),
        ...(options.targetNodes !== undefined ? { target_nodes: options.targetNodes } : {}),
        ...(options.allNodes ? { all_nodes: true } : {}),
        ...(options.includeMemory !== undefined ? { include_memory: options.includeMemory } : {}),
      },
    );
  }

  /** Inspects live CHBL Home-ring cache coverage and 15-minute launch heat for a template. */
  static async prewarmStatus(
    templateId: string,
    options: MaboxClientOptions & { pool?: string } = {},
  ): Promise<TemplatePrewarmView> {
    const client = new MaboxClient(options);
    const poolQuery = options.pool ? `&pool=${encodeURIComponent(options.pool)}` : "";
    return client.request<TemplatePrewarmView>(
      "GET",
      `/v1/templates/${encodeURIComponent(templateId)}/prewarm?tenant=${encodeURIComponent(client.tenant)}${poolQuery}`,
    );
  }
}
