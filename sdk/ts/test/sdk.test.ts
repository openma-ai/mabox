import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";
import {
  MaboxClient,
  Mount,
  STDIO_CHANNELS,
  Sandbox,
  Secret,
  Template,
  allowHosts,
  buildPolicyWire,
  denyAllNetwork,
  netRule,
  normalizeCommand,
  tapNetwork,
} from "../src/index.ts";

interface MockSandbox {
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
  policy: Record<string, unknown>;
}

interface MockExecOp {
  operationId: string;
  program: string;
  args: string[];
  env?: Record<string, string>;
  stdout: number[];
  stderr: number[];
  exitCode: number;
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const raw = Buffer.concat(chunks).toString("utf8");
  return raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(body),
  });
  res.end(body);
}

/**
 * In-process mock mabox-control-server faithfully exercising every HTTP route
 * used by `@mabox/sdk`, including `wait_ms`, NDJSON `/stream`, auth headers,
 * checkpoint/fork, and transaction rollback.
 */
async function startMockControlServer() {
  const sandboxes = new Map<string, MockSandbox>();
  const templates = new Map<string, Record<string, unknown>>();
  const checkpoints = new Map<string, Record<string, unknown>>();
  const apiKeys = new Map<string, Record<string, unknown>>();
  const ops = new Map<string, { phase: string; error: string | null }>();
  const execOps = new Map<string, MockExecOp>();
  const virtualFs = new Map<string, Buffer>();
  const recordedRequests: Array<{ method: string; url: string; body: Record<string, unknown> }> =
    [];
  let opSeq = 1;

  const server = createServer(async (req, res) => {
    const method = req.method ?? "GET";
    const urlObj = new URL(req.url ?? "/", "http://127.0.0.1");
    const pathname = urlObj.pathname;

    if (req.headers.authorization !== "Bearer test-token") {
      sendJson(res, 401, { error: "unauthorized" });
      return;
    }

    if (method === "GET" && pathname === "/v1/state") {
      sendJson(res, 200, {
        nodes: [{ id: "node-1", capacity_cpu: 4, capacity_memory_mib: 8192 }],
      });
      return;
    }

    if (method === "POST" && pathname === "/v1/keys") {
      const body = await readJson(req);
      recordedRequests.push({ method, url: pathname, body });
      const keyId = String(body.key_id ?? `k-${apiKeys.size + 1}`);
      const record = {
        key_id: keyId,
        tenant: String(body.tenant ?? "default"),
        role: String(body.role ?? "tenant"),
        key_prefix: `mbx_${keyId}`,
        description: String(body.description ?? ""),
        created_unix_ms: Date.now(),
        expires_at_unix_ms:
          typeof body.expires_in_secs === "number"
            ? Date.now() + body.expires_in_secs * 1000
            : (body.expires_at_unix_ms ?? null),
        revoked: false,
      };
      apiKeys.set(keyId, record);
      sendJson(res, 201, {
        key: record,
        plaintext_token: `mbx_${keyId}.0123456789abcdef0123456789abcdef0123456789abcdef`,
      });
      return;
    }

    if (method === "GET" && pathname === "/v1/keys") {
      const tenantFilter = urlObj.searchParams.get("tenant");
      const list = [...apiKeys.values()].filter(
        (k) => !tenantFilter || k.tenant === tenantFilter,
      );
      sendJson(res, 200, { keys: list });
      return;
    }

    if (method === "DELETE" && pathname.startsWith("/v1/keys/")) {
      const keyId = decodeURIComponent(pathname.slice("/v1/keys/".length));
      const existing = apiKeys.get(keyId);
      if (!existing) {
        sendJson(res, 404, { error: "API key not found" });
        return;
      }
      existing.revoked = true;
      sendJson(res, 200, { revoked: true, key: existing });
      return;
    }

    if (method === "GET" && pathname === "/v1/quotas") {
      const tenant = urlObj.searchParams.get("tenant") ?? "default";
      const activeSandboxes = [...sandboxes.values()].filter(
        (s) => s.tenant === tenant && s.observed !== "Stopped",
      ).length;
      const storageBytes = [...checkpoints.values()]
        .filter((cp) => cp.tenant === tenant)
        .reduce((acc, cp) => acc + Number(cp.storage_bytes ?? 0), 0);
      sendJson(res, 200, {
        tenant,
        limits: {
          max_sandboxes: 20,
          max_disk_mib: 65536,
          max_concurrent_builds: 4,
          max_storage_bytes: 10 * 1024 * 1024 * 1024,
          max_egress_bytes: 5 * 1024 * 1024 * 1024,
          egress_window_ms: 86_400_000,
          rate_limit_rps: 50,
          rate_limit_burst: 100,
        },
        usage: {
          active_sandboxes: activeSandboxes,
          allocated_disk_mib: 0,
          concurrent_builds: 0,
          storage_bytes: storageBytes,
          egress_bytes: 2048,
        },
      });
      return;
    }

    if (method === "GET" && pathname === "/v1/profiles") {
      sendJson(res, 200, {
        profiles: [
          {
            name: "coding-agent",
            description: "Coding profile",
            default_vcpu_count: 2,
            default_memory_mib: 2048,
            track_dirty_pages: true,
            evict_on_pause: true,
            prefer_uffd: true,
            required_capabilities: ["vsock", "mmap"],
          },
        ],
      });
      return;
    }

    if (method === "GET" && pathname === "/v1/templates") {
      const tenant = urlObj.searchParams.get("tenant");
      const list = [...templates.values()].filter((t) => !tenant || t.tenant === tenant);
      sendJson(res, 200, { templates: list });
      return;
    }

    if (method === "POST" && pathname === "/v1/templates") {
      const body = await readJson(req);
      recordedRequests.push({ method, url: pathname, body });
      const tenant = String(body.tenant ?? "default");
      const templateId = String(body.template_id);
      const key = `${tenant}/${templateId}`;
      const prev = templates.get(key);
      const version = prev ? Number(prev.version ?? 0) + 1 : 1;
      const shouldBuild = body.build !== false;
      const now = Date.now();
      const specObj = (body.spec ?? {}) as Record<string, unknown>;
      const baseTemplateId =
        (body.base_template_id as string | undefined) ??
        (specObj.base_template_id as string | undefined) ??
        null;
      const record: Record<string, unknown> = {
        tenant,
        template_id: templateId,
        alias: body.alias ?? null,
        version,
        status: shouldBuild ? "pending" : "ready",
        base_template_id: baseTemplateId,
        spec: body.spec,
        rootfs_digest:
          (body.rootfs_digest as string | undefined) ??
          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        golden_snapshot: (body.golden_snapshot as Record<string, unknown> | undefined) ?? {
          source_sandbox: `tmpl-build-${templateId}`,
          checkpoint_id: `tmpl-${templateId}-v${version}`,
        },
        init_path: "/sbin/mabox-init",
        oci_metadata: { env: { PATH: "/usr/local/bin:/usr/bin:/bin" }, working_dir: "/app" },
        build_logs: ["mock build started"],
        error: null,
        created_unix_ms: prev ? prev.created_unix_ms : now,
        updated_unix_ms: now,
      };
      templates.set(key, record);
      // Simulate worker finishing build on next poll.
      sendJson(res, shouldBuild ? 202 : 200, record);
      return;
    }

    if (pathname.startsWith("/v1/templates/")) {
      const rest = pathname.slice("/v1/templates/".length);
      const tenant = urlObj.searchParams.get("tenant") ?? "default";
      if (rest.endsWith("/prewarm")) {
        const templateId = decodeURIComponent(rest.slice(0, -"/prewarm".length));
        const key = `${tenant}/${templateId}`;
        const found =
          templates.get(key) ??
          [...templates.values()].find((t) => t.tenant === tenant && t.alias === templateId);
        if (!found) {
          sendJson(res, 404, { error: "template not found" });
          return;
        }
        let body: Record<string, unknown> = {};
        if (method === "POST") {
          body = await readJson(req);
          recordedRequests.push({ method, url: req.url ?? pathname, body });
        } else {
          recordedRequests.push({ method, url: req.url ?? pathname, body: {} });
        }
        const targetNodes =
          body.all_nodes === true ? 2 : Number(body.target_nodes ?? 2);
        const warmNodes = targetNodes >= 2 ? ["node-1", "node-2"] : ["node-1"];
        sendJson(res, 200, {
          tenant,
          template_id: String(found.template_id),
          pool: String(body.pool ?? "default"),
          primary_affinity_key: `golden:tmpl-build-${String(found.template_id)}:tmpl-${String(found.template_id)}-v1`,
          target_nodes: targetNodes,
          desired_auto_replicas: 2,
          heat_launches_15m: 5,
          total_pool_nodes: 2,
          chbl_home_order: ["node-1", "node-2"],
          already_warm_nodes: method === "GET" ? warmNodes : [],
          dispatched_nodes: method === "POST" ? warmNodes : [],
          warm_nodes: warmNodes,
          pending_nodes: [],
          ready: true,
        });
        return;
      }
      const templateId = decodeURIComponent(rest);
      const key = `${tenant}/${templateId}`;
      const found =
        templates.get(key) ??
        [...templates.values()].find((t) => t.tenant === tenant && t.alias === templateId);
      if (!found) {
        sendJson(res, 404, { error: "template not found" });
        return;
      }
      if (method === "GET") {
        if (found.status === "pending") {
          found.status = "ready";
          found.updated_unix_ms = Date.now();
        }
        sendJson(res, 200, found);
        return;
      }
      if (method === "DELETE") {
        templates.delete(`${String(found.tenant)}/${String(found.template_id)}`);
        sendJson(res, 200, found);
        return;
      }
    }

    if (method === "GET" && pathname === "/v1/checkpoints") {
      const tenant = urlObj.searchParams.get("tenant");
      const sandboxFilter = urlObj.searchParams.get("sandbox");
      const list = [...checkpoints.values()].filter(
        (cp) => (!tenant || cp.tenant === tenant) && (!sandboxFilter || cp.sandbox === sandboxFilter),
      );
      sendJson(res, 200, { checkpoints: list });
      return;
    }

    if (method === "POST" && pathname.startsWith("/v1/sandboxes/") && pathname.endsWith("/fork")) {
      const body = await readJson(req);
      recordedRequests.push({ method, url: pathname, body });
      const sbId = decodeURIComponent(
        pathname.slice("/v1/sandboxes/".length, -"/fork".length),
      );
      const tenant = String(body.tenant ?? urlObj.searchParams.get("tenant") ?? "default");
      const childTenant = String(body.child_tenant ?? tenant);
      const count = Number(body.count ?? 1);
      const baseId = String(body.child_sandbox ?? `fork-${sbId}`);
      const parent = sandboxes.get(`${tenant}/${sbId}`);
      if (!parent) {
        sendJson(res, 404, { error: "parent not found" });
        return;
      }
      const cpId =
        typeof body.checkpoint_id === "string"
          ? body.checkpoint_id
          : `fork-ephem-${recordedRequests.length}`;
      const forkSource = typeof body.checkpoint_id === "string" ? "checkpoint" : "live";
      const children: MockSandbox[] = [];
      for (let i = 0; i < count; i += 1) {
        const cid = count === 1 ? baseId : `${baseId}-${i}`;
        const child: MockSandbox = {
          ...structuredClone(parent),
          tenant: childTenant,
          sandbox: cid,
          desired: "Running",
          observed: "Running",
          checkpoint: { source_sandbox: sbId, checkpoint_id: cpId },
          revision: 1,
          ...(body.policy_override
            ? { policy: structuredClone(body.policy_override as Record<string, unknown>) }
            : {}),
        };
        sandboxes.set(`${childTenant}/${cid}`, child);
        children.push(child);
      }
      sendJson(res, 200, {
        operation_id: `op-live-fork-${recordedRequests.length}`,
        replayed: false,
        fork_source: forkSource,
        ...(forkSource === "live" ? { ephemeral_checkpoint_id: cpId } : {}),
        checkpoint_ms: forkSource === "live" ? 12 : 0,
        fork_ms: 18,
        sandbox: children[0],
        sandboxes: children,
        operations: children.map((c, i) => ({
          operation_id: `op-fork-${i}`,
          replayed: false,
          sandbox: c,
        })),
      });
      return;
    }

    if (pathname.startsWith("/v1/sandboxes/") && pathname.includes("/checkpoints")) {
      const rest = pathname.slice("/v1/sandboxes/".length);
      const splitIdx = rest.indexOf("/checkpoints");
      const sandboxId = decodeURIComponent(rest.slice(0, splitIdx));
      const tail = rest.slice(splitIdx + "/checkpoints".length);
      const tenant = urlObj.searchParams.get("tenant") ?? "default";
      if (method === "GET" && (tail === "" || tail === "/")) {
        const list = [...checkpoints.values()].filter(
          (cp) => cp.tenant === tenant && cp.sandbox === sandboxId,
        );
        sendJson(res, 200, { checkpoints: list });
        return;
      }
      if (tail.startsWith("/") && tail.length > 1) {
        const cpId = decodeURIComponent(tail.slice(1));
        const cpKey = `${tenant}/${sandboxId}/${cpId}`;
        const existing = checkpoints.get(cpKey);
        if (!existing) {
          sendJson(res, 404, { error: "checkpoint not found" });
          return;
        }
        if (method === "GET") {
          sendJson(res, 200, existing);
          return;
        }
        if (method === "DELETE") {
          const pinnedBy = [...sandboxes.values()].find(
            (s) =>
              s.tenant === tenant &&
              s.observed !== "Stopped" &&
              s.checkpoint?.source_sandbox === sandboxId &&
              s.checkpoint?.checkpoint_id === cpId,
          );
          if (pinnedBy) {
            sendJson(res, 409, {
              error: `checkpoint ${sandboxId}:${cpId} is pinned by active sandbox ${pinnedBy.sandbox}`,
            });
            return;
          }
          checkpoints.delete(cpKey);
          sendJson(res, 200, {
            deleted: true,
            status: "deleted",
            checkpoint: { ...existing, status: "deleting", deleted_unix_ms: Date.now() },
          });
          return;
        }
      }
    }

    if (method === "GET" && pathname === "/v1/audit") {
      sendJson(res, 200, {
        events: [
          {
            timestamp_unix_ms: Date.now(),
            tenant: "acme",
            sandbox: "sb-1",
            action: "create",
            detail: "created",
          },
        ],
      });
      return;
    }

    if (method === "GET" && pathname === "/v1/metering/usage") {
      const tenant = urlObj.searchParams.get("tenant") ?? "acme";
      const fromUnixMs = Number(urlObj.searchParams.get("from_unix_ms") ?? 0);
      const toUnixMs = Number(urlObj.searchParams.get("to_unix_ms") ?? 10_000);
      recordedRequests.push({
        method,
        url: req.url ?? pathname,
        body: { tenant, from_unix_ms: fromUnixMs, to_unix_ms: toUnixMs },
      });
      sendJson(res, 200, {
        from_unix_ms: fromUnixMs,
        to_unix_ms: toUnixMs,
        tenants: [
          {
            tenant,
            sandbox_count: 1,
            active_vcpu_seconds: 20,
            active_memory_gib_seconds: 5,
            paused_storage_bytes: 16_777_216,
            proxy_egress_bytes: 4096,
            sandboxes: [
              {
                tenant,
                sandbox: "sb-1",
                vcpu_count: 2,
                memory_mib: 512,
                active_seconds: 10,
                active_vcpu_seconds: 20,
                active_memory_gib_seconds: 5,
                paused_storage_bytes: 16_777_216,
                proxy_egress_bytes: 4096,
              },
            ],
          },
        ],
        total_active_vcpu_seconds: 20,
        total_active_memory_gib_seconds: 5,
        total_paused_storage_bytes: 16_777_216,
        total_proxy_egress_bytes: 4096,
      });
      return;
    }

    if (method === "POST" && pathname === "/v1/nodes/defrag") {
      const body = await readJson(req);
      recordedRequests.push({ method, url: pathname, body });
      const dryRun = Boolean(body.dry_run);
      sendJson(res, 200, {
        planned: [
          {
            tenant: "acme",
            sandbox: "sb-1",
            source_node: "node-2",
            target_node: "node-1",
            vcpu_count: 1,
            memory_mib: 256,
            current_revision: 3,
            current_generation: 1,
            current_fence_token: 1,
          },
        ],
        paused_operations: dryRun ? [] : ["op-defrag-pause-1"],
        restored_operations: [],
        drained_nodes: dryRun ? [] : ["node-3"],
      });
      return;
    }

    if (method === "GET" && pathname === "/v1/edges") {
      const pool = urlObj.searchParams.get("pool") ?? "gcp-us";
      sendJson(res, 200, {
        edges: [
          {
            edge_id: "edge-us-1",
            pool,
            tunnel_addr: "10.0.1.10:9443",
            public_addr: "https://edge-us-1.mabox.dev",
            connected_workers: 4,
            last_heartbeat_unix_ms: Date.now(),
          },
        ],
      });
      return;
    }

    if (method === "POST" && pathname === "/v1/sandboxes/agent-token") {
      const body = await readJson(req);
      const sandbox = String(body.sandbox);
      sendJson(res, 200, {
        token: `v1.agent.${sandbox}`,
        sandbox,
        pool: "gcp-us",
        scope: "agent",
        expires_at_unix_s: Math.floor(Date.now() / 1000) + Number(body.ttl_secs ?? 3600),
        edges: [
          {
            edge_id: "edge-us-1",
            pool: "gcp-us",
            tunnel_addr: "10.0.1.10:9443",
            public_addr: "https://edge-us-1.mabox.dev",
            connected_workers: 4,
            last_heartbeat_unix_ms: Date.now(),
          },
        ],
      });
      return;
    }

    if (method === "POST" && pathname === "/v1/nodes/rebalance") {
      const body = await readJson(req);
      recordedRequests.push({ method, url: pathname, body });
      const dryRun = Boolean(body.dry_run);
      sendJson(res, 200, {
        planned: [
          {
            tenant: "acme",
            sandbox: "sb-idle",
            source_node: "seed-1",
            target_node: "burst-1",
            vcpu_count: 1,
            memory_mib: 512,
            current_revision: 4,
            current_generation: 1,
            current_fence_token: 2,
            reason: "overcommitted",
          },
        ],
        paused_operations: dryRun ? [] : ["op-rebalance-pause-1"],
        restored_operations: [],
        overcommitted_nodes: ["seed-1"],
        preempting_nodes: [],
      });
      return;
    }

    if (method === "POST" && pathname === "/v1/nodes/claim-pending") {
      const body = await readJson(req);
      recordedRequests.push({ method, url: pathname, body });
      sendJson(res, 200, { assigned: [{ operation_id: "op-claim-1", sandbox: "sb-queued" }] });
      return;
    }

    if (method === "POST" && pathname === "/v1/autoscaler/reconcile") {
      const body = await readJson(req);
      recordedRequests.push({ method, url: pathname, body });
      sendJson(res, 200, {
        skipped_lease_held: false,
        lease_holder: "cloudrun-rev1-pid1",
        dry_run: Boolean(body.dry_run),
        decision: {
          scale_up_count: 1,
          scale_up_roles: ["burst"],
          scale_down_nodes: [],
          trigger_rebalance: false,
          trigger_defrag: false,
          reason: "scale_up=1 to shed mild-overcommit sponge overflow",
        },
        created_instances: [],
        deleted_instances: [],
        rebalance_paused: 0,
        rebalance_restored: 0,
        defrag_paused: 0,
        defrag_restored: 0,
      });
      return;
    }

    if (method === "GET" && pathname.startsWith("/v1/ingress/route/")) {
      const sandboxId = decodeURIComponent(pathname.slice("/v1/ingress/route/".length));
      const found = [...sandboxes.values()].find((s) => s.sandbox === sandboxId);
      if (!found) {
        sendJson(res, 404, { error: "sandbox not found" });
        return;
      }
      sendJson(res, 200, {
        tenant: found.tenant,
        sandbox: found.sandbox,
        pool: typeof found.policy.pool === "string" ? found.policy.pool : "default",
        observed: found.observed.toLowerCase(),
        assigned_node: found.assigned_node,
        revision: found.revision,
        runtime_generation: found.runtime_generation,
        fence_token: found.fence_token,
      });
      return;
    }

    if (method === "POST" && pathname === "/v1/sandboxes/preview-url") {
      const body = await readJson(req);
      recordedRequests.push({ method, url: pathname, body });
      const tenant = String(body.tenant ?? "acme");
      const sandboxId = String(body.sandbox ?? "");
      const port = Number(body.port ?? 0);
      const path = typeof body.path === "string" ? body.path : "/";
      const scheme = typeof body.scheme === "string" ? body.scheme : "https";
      const found = sandboxes.get(`${tenant}/${sandboxId}`);
      if (!found) {
        sendJson(res, 404, { error: "sandbox not found" });
        return;
      }
      const pool = typeof found.policy.pool === "string" ? found.policy.pool : "default";
      const host =
        pool === "default" ? `${port}-${sandboxId}.mabox.dev` : `${port}-${sandboxId}.${pool}.mabox.dev`;
      const token = `v1.mock.${port}`;
      sendJson(res, 200, {
        url: `${scheme}://${host}${path}?mabox_token=${token}`,
        host,
        pool,
        port,
        token,
        expires_at_unix_s: Math.floor(Date.now() / 1000) + Number(body.ttl_secs ?? 3600),
      });
      return;
    }

    if (method === "GET" && pathname.startsWith("/v1/operation/")) {
      const id = decodeURIComponent(pathname.slice("/v1/operation/".length));
      const op = ops.get(id) ?? { phase: "Succeeded", error: null };
      sendJson(res, 200, { operation: op, result: null });
      return;
    }

    if (method === "GET" && pathname.startsWith("/v1/exec/") && pathname.endsWith("/stream")) {
      const id = decodeURIComponent(
        pathname.slice("/v1/exec/".length, pathname.length - "/stream".length),
      );
      const exec = execOps.get(id);
      if (!exec) {
        sendJson(res, 404, { error: "not found" });
        return;
      }
      res.writeHead(200, { "content-type": "application/x-ndjson" });
      res.write(`${JSON.stringify({ kind: "accepted", operation_id: id })}\n`);
      if (exec.stdout.length > 0) {
        const mid = Math.max(1, Math.floor(exec.stdout.length / 2));
        res.write(`${JSON.stringify({ kind: "stdout", data: exec.stdout.slice(0, mid) })}\n`);
        if (mid < exec.stdout.length) {
          res.write(`${JSON.stringify({ kind: "stdout", data: exec.stdout.slice(mid) })}\n`);
        }
      }
      if (exec.stderr.length > 0) {
        res.write(`${JSON.stringify({ kind: "stderr", data: exec.stderr })}\n`);
      }
      res.write(`${JSON.stringify({ kind: "finished", exit_code: exec.exitCode })}\n`);
      res.end();
      return;
    }

    if (method === "GET" && pathname.startsWith("/v1/exec/")) {
      const id = decodeURIComponent(pathname.slice("/v1/exec/".length));
      const exec = execOps.get(id);
      if (!exec) {
        sendJson(res, 404, { error: "not found" });
        return;
      }
      sendJson(res, 200, {
        operation_id: id,
        phase: "Succeeded",
        error: null,
        result: {
          stdout: exec.stdout,
          stderr: exec.stderr,
          exit_code: exec.exitCode,
        },
      });
      return;
    }

    if (method === "POST" && pathname === "/v1/exec") {
      const body = await readJson(req);
      recordedRequests.push({ method, url: pathname, body });
      const key = `${String(body.tenant)}/${String(body.sandbox)}`;
      const sb = sandboxes.get(key);
      if (!sb) {
        sendJson(res, 404, { error: "sandbox not found" });
        return;
      }
      const opId = `exec-op-${opSeq++}`;
      const program = String(body.program);
      const args = (body.args as string[]) ?? [];
      const env = (body.env as Record<string, string>) ?? {};
      let stdoutStr = "";
      let stderrStr = "";
      let exitCode = 0;

      // Simulate SandboxFS write/read/stat/list commands cleanly.
      if (program === "/bin/sh" && args[0] === "-c" && args[1]?.includes("MABOX_FS_B64")) {
        const target = args[3] ?? "";
        virtualFs.set(target, Buffer.from(env.MABOX_FS_B64 ?? "", "base64"));
      } else if (program === "/bin/sh" && args[0] === "-c" && args[1]?.includes('base64 "$1"')) {
        const target = args[3] ?? "";
        const data = virtualFs.get(target);
        if (!data) {
          stderrStr = "No such file";
          exitCode = 1;
        } else {
          stdoutStr = data.toString("base64");
        }
      } else if (program === "/bin/sh" && args[0] === "-c" && args[1]?.includes("MISSING")) {
        const target = args[3] ?? "";
        const data = virtualFs.get(target);
        stdoutStr = data ? `OK f ${data.length}\n` : "MISSING\n";
      } else if (program === "/bin/sh" && args[0] === "-c" && args[1]?.includes("for f in")) {
        const dir = (args[3] ?? "").replace(/\/+$/, "");
        const lines: string[] = [];
        for (const [k, v] of virtualFs.entries()) {
          if (k.startsWith(`${dir}/`)) {
            const name = k.slice(dir.length + 1);
            if (!name.includes("/")) {
              lines.push(`f\t${v.length}\t${name}`);
            }
          }
        }
        stdoutStr = `${lines.join("\n")}\n`;
      } else if (program === "stream-cmd") {
        stdoutStr = "line-1\nline-2\n";
      } else {
        stdoutStr = `ran:${program}:${args.join(",")}`;
      }

      const stdout = Array.from(Buffer.from(stdoutStr, "utf8"));
      const stderr = Array.from(Buffer.from(stderrStr, "utf8"));
      execOps.set(opId, { operationId: opId, program, args, env, stdout, stderr, exitCode });
      sb.revision += 1;

      // Return unsettled for `stream-cmd` so SDK exercises `/v1/exec/{id}/stream` NDJSON path!
      if (program === "stream-cmd") {
        sendJson(res, 200, { operation_id: opId, replayed: false, sandbox: sb });
      } else {
        sendJson(res, 200, {
          operation_id: opId,
          replayed: false,
          sandbox: sb,
          phase: "Succeeded",
          result: { stdout, stderr, exit_code: exitCode },
        });
      }
      return;
    }

    if (method === "POST" && pathname === "/v1/command") {
      const body = await readJson(req);
      recordedRequests.push({ method, url: pathname, body });
      const op = String(body.op);
      const tenant = String(op === "fork" ? body.source_tenant : body.tenant);
      const sandbox = String(op === "fork" ? body.source_sandbox : body.sandbox);
      const key = `${tenant}/${sandbox}`;

      if (op === "get") {
        const sb = sandboxes.get(key);
        if (!sb) {
          sendJson(res, 404, { error: "not found" });
          return;
        }
        sendJson(res, 200, sb);
        return;
      }

      const opId = `op-${opSeq++}`;
      ops.set(opId, { phase: "Succeeded", error: null });

      if (op === "create") {
        const spec = (body.spec as Record<string, unknown>) ?? {};
        const policy = structuredClone((body.policy as Record<string, unknown>) ?? {});
        let imageRef = String(spec.image_ref ?? "/rootfs.ext4");
        if (typeof body.template === "string") {
          const tmpl =
            templates.get(`${tenant}/${body.template}`) ??
            [...templates.values()].find((t) => t.tenant === tenant && t.alias === body.template);
          if (!tmpl) {
            sendJson(res, 404, { error: "template not found" });
            return;
          }
          imageRef = `cas://${String(tmpl.rootfs_digest)}`;
          policy.template = tmpl.template_id;
          policy.template_snapshot = tmpl.golden_snapshot;
          policy.template_init_path = tmpl.init_path;
        }
        if (spec.disk_size_mib !== undefined) {
          policy.disk_size_mib = spec.disk_size_mib;
        }
        const sb: MockSandbox = {
          tenant,
          sandbox,
          image_ref: imageRef,
          desired: "Stopped",
          observed: "Creating",
          runtime_generation: 0,
          fence_token: 0,
          assigned_node: null,
          checkpoint: null,
          revision: 1,
          last_activity_unix_ms: Date.now(),
          lease: {
            expires_at_unix_ms: Date.now() + 60_000,
            hard_deadline_unix_ms: Date.now() + 300_000,
            renewal_window_ms: 30_000,
          },
          policy,
        };
        sandboxes.set(key, sb);
        sendJson(res, 200, { operation_id: opId, replayed: false, sandbox: sb });
        return;
      }

      const sb = sandboxes.get(key);
      if (!sb) {
        sendJson(res, 404, { error: "not found" });
        return;
      }

      if (op === "assign") {
        sb.assigned_node = String(body.node_id);
        sb.desired = "Running";
        sb.observed = "Running";
        sb.runtime_generation += 1;
        sb.revision += 1;
      } else if (op === "pause") {
        sb.desired = "Paused";
        sb.observed = "Paused";
        const cpId = String(body.checkpoint_id);
        sb.checkpoint = { source_sandbox: sandbox, checkpoint_id: cpId };
        sb.revision += 1;
        checkpoints.set(`${tenant}/${sandbox}/${cpId}`, {
          tenant,
          sandbox,
          checkpoint_id: cpId,
          status: "active",
          node_id: sb.assigned_node,
          storage_bytes: 4096,
          created_unix_ms: Date.now(),
        });
      } else if (op === "resume" || op === "restore") {
        sb.desired = "Running";
        sb.observed = "Running";
        if (op === "restore" && typeof body.checkpoint_id === "string") {
          sb.checkpoint = { source_sandbox: sandbox, checkpoint_id: body.checkpoint_id };
        }
        sb.revision += 1;
      } else if (op === "destroy") {
        sb.desired = "Stopped";
        sb.observed = "Stopped";
        sb.assigned_node = null;
        sb.revision += 1;
      } else if (op === "renew_lease") {
        sb.lease.expires_at_unix_ms += Number(body.extension_ms ?? 0);
        sb.revision += 1;
      } else if (op === "fork") {
        const childTenant = String(body.child_tenant ?? tenant);
        const childSandbox = String(body.child_sandbox);
        const requestedCp =
          typeof body.checkpoint_id === "string"
            ? { source_sandbox: sandbox, checkpoint_id: body.checkpoint_id }
            : sb.checkpoint;
        const child: MockSandbox = {
          ...structuredClone(sb),
          tenant: childTenant,
          sandbox: childSandbox,
          observed: "Paused",
          desired: "Paused",
          assigned_node: null,
          checkpoint: requestedCp,
          revision: 1,
          ...(body.policy_override
            ? { policy: structuredClone(body.policy_override as Record<string, unknown>) }
            : {}),
        };
        sandboxes.set(`${childTenant}/${childSandbox}`, child);
        sb.revision += 1;
        sendJson(res, 200, { operation_id: opId, replayed: false, sandbox: child });
        return;
      }
      sendJson(res, 200, { operation_id: opId, replayed: false, sandbox: sb });
      return;
    }

    sendJson(res, 404, { error: `unhandled ${method} ${pathname}` });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address() as AddressInfo;
  return {
    endpoint: `http://127.0.0.1:${address.port}`,
    recordedRequests,
    sandboxes,
    close: () => {
      server.closeAllConnections();
      return new Promise<void>((resolve, reject) =>
        server.close((e) => (e ? reject(e) : resolve())),
      );
    },
  };
}

test("policy builders produce Gondolin-style network, secret, and shadow mount wire payloads", () => {
  const wire = buildPolicyWire({
    profile: "coding-agent",
    network: allowHosts(["api.github.com", "*.pypi.org"], { blockedHosts: ["evil.pypi.org"] }),
    secrets: {
      GITHUB_TOKEN: Secret.fromRef("env://GITHUB_TOKEN", ["api.github.com"]),
    },
    mounts: {
      "/workspace": Mount.memory(),
      "/repo": Mount.shadow("/artifacts/repo.ext4", {
        hide: [".env", ".git/hooks"],
        writeMode: "ephemeral",
      }),
    },
  });

  assert.equal(wire.profile, "coding-agent");
  assert.equal(wire.network?.default_egress, "Deny");
  assert.deepEqual(wire.network?.allowed_hosts, ["api.github.com", "*.pypi.org"]);
  assert.deepEqual(wire.network?.blocked_hosts, ["evil.pypi.org"]);
  assert.deepEqual(wire.secrets, [
    {
      env_name: "GITHUB_TOKEN",
      allowed_hosts: ["api.github.com"],
      secret_ref: "env://GITHUB_TOKEN",
    },
  ]);
  assert.equal(wire.mounts?.length, 2);
  assert.equal(wire.mounts?.[0]?.kind, "memory");
  assert.equal(wire.mounts?.[1]?.kind, "shadow");
  assert.deepEqual(wire.mounts?.[1]?.hide_paths, [".env", ".git/hooks"]);
  assert.equal(denyAllNetwork().default_egress, "Deny");
  assert.deepEqual(normalizeCommand("echo hi"), { program: "/bin/sh", args: ["-lc", "echo hi"] });
  assert.deepEqual(normalizeCommand(["node", "-v"]), { program: "node", args: ["-v"] });
});

test("Sandbox lifecycle, await using, ExecProcess streaming, fs, checkpoint/fork, transaction, and asTools", async () => {
  const mock = await startMockControlServer();
  try {
    let createdId = "";
    {
      await using sb = await Sandbox.create({
        endpoint: mock.endpoint,
        token: "test-token",
        tenant: "acme",
        sandboxId: "sb-1",
        profile: "coding-agent",
        network: allowHosts(["api.github.com"]),
        secrets: {
          GITHUB_TOKEN: Secret.fromRef("env://GITHUB_TOKEN", ["api.github.com"]),
        },
        mounts: {
          "/workspace": Mount.memory(),
        },
      });
      createdId = sb.id;
      assert.equal(sb.record.observed, "Running");

      // 1) Direct await ExecProcess (1-RTT settled)
      const direct = await sb.exec(["echo", "hello"]);
      assert.equal(direct.ok, true);
      assert.equal(direct.text(), "ran:echo:hello");

      // 2) Streaming ExecProcess via NDJSON `/v1/exec/{id}/stream`
      const streamedLines: string[] = [];
      const streamProc = sb.exec(["stream-cmd"]);
      for await (const line of streamProc.lines()) {
        streamedLines.push(line);
      }
      assert.deepEqual(streamedLines, ["line-1", "line-2"]);
      const streamRes = await streamProc;
      assert.equal(streamRes.exitCode, 0);

      // 3) SandboxFS write / read / stat / listDir
      await sb.fs.writeFile("/workspace/notes.txt", "wave5-gondolin-style\n", {
        createParents: true,
      });
      assert.equal(await sb.fs.readText("/workspace/notes.txt"), "wave5-gondolin-style\n");
      assert.equal(await sb.fs.exists("/workspace/notes.txt"), true);
      assert.equal(await sb.fs.exists("/workspace/missing.txt"), false);
      const entries = await sb.fs.listDir("/workspace");
      assert.equal(entries.length, 1);
      assert.equal(entries[0]?.name, "notes.txt");

      // 4) Checkpoint + CoW Fork
      const cp = await sb.checkpoint("cp-base");
      assert.equal(cp.id, "cp-base");
      await using child = await cp.fork({ sandboxId: "sb-fork-1" });
      assert.equal(child.id, "sb-fork-1");
      assert.equal(child.record.observed, "Running");

      // 5) Transaction rollback on thrown error
      await assert.rejects(
        sb.transaction(async () => {
          throw new Error("simulated test failure");
        }),
        /simulated test failure/,
      );
      const opsSent = mock.recordedRequests
        .filter((r) => r.url === "/v1/command")
        .map((r) => r.body.op);
      assert.ok(opsSent.includes("restore"), "failed transaction must restore savepoint");

      // 6) Agent Tool export (`asTools()`)
      const tools = sb.asTools();
      const names = tools.map((t) => t.name);
      assert.deepEqual(names, [
        "sandbox_exec",
        "sandbox_read_file",
        "sandbox_write_file",
        "sandbox_list_dir",
        "sandbox_checkpoint",
      ]);
      const readTool = tools.find((t) => t.name === "sandbox_read_file");
      assert.ok(readTool);
      const toolOut = (await readTool.execute({ path: "/workspace/notes.txt" })) as {
        content: string;
      };
      assert.equal(toolOut.content, "wave5-gondolin-style\n");

      // 7) Audit events
      const events = await sb.audit();
      assert.equal(events.length, 1);
    }

    // `await using` must have destroyed `sb-1` automatically on block exit!
    assert.equal(mock.sandboxes.get(`acme/${createdId}`)?.observed, "Stopped");
  } finally {
    await mock.close();
  }
});

test("MaboxClient.meteringUsage and MaboxClient.defragNodes query control plane endpoints", async () => {
  const mock = await startMockControlServer();
  try {
    const client = new MaboxClient({
      endpoint: mock.endpoint,
      token: "test-token",
      tenant: "acme",
    });

    const usage = await client.meteringUsage({
      tenant: "tenant-billing",
      fromUnixMs: 1_000,
      toUnixMs: 11_000,
    });
    assert.equal(usage.from_unix_ms, 1_000);
    assert.equal(usage.to_unix_ms, 11_000);
    assert.equal(usage.tenants.length, 1);
    assert.equal(usage.tenants[0]?.tenant, "tenant-billing");
    assert.equal(usage.tenants[0]?.sandbox_count, 1);
    assert.equal(usage.total_active_vcpu_seconds, 20);
    assert.equal(usage.total_active_memory_gib_seconds, 5);
    assert.equal(usage.total_paused_storage_bytes, 16_777_216);
    assert.equal(usage.total_proxy_egress_bytes, 4096);

    const meteringReq = mock.recordedRequests.find((r) =>
      r.url.startsWith("/v1/metering/usage"),
    );
    assert.equal(
      meteringReq?.url,
      "/v1/metering/usage?tenant=tenant-billing&from_unix_ms=1000&to_unix_ms=11000",
    );

    const dryReport = await client.defragNodes({
      dryRun: true,
      maxSourceUtilizationPct: 30,
      maxMigrations: 4,
    });
    assert.equal(dryReport.planned.length, 1);
    assert.equal(dryReport.planned[0]?.source_node, "node-2");
    assert.equal(dryReport.planned[0]?.target_node, "node-1");
    assert.deepEqual(dryReport.paused_operations, []);

    const liveReport = await client.defragNodes({ dryRun: false });
    assert.deepEqual(liveReport.paused_operations, ["op-defrag-pause-1"]);
    assert.deepEqual(liveReport.drained_nodes, ["node-3"]);

    const defragReqs = mock.recordedRequests.filter((r) => r.url === "/v1/nodes/defrag");
    assert.equal(defragReqs.length, 2);
    assert.deepEqual(defragReqs[0]?.body, {
      dry_run: true,
      max_source_utilization_pct: 30,
      max_migrations: 4,
    });
    assert.deepEqual(defragReqs[1]?.body, { dry_run: false });

    const rebal = await client.rebalanceNodes({
      dryRun: true,
      maxHostMemoryUsedPct: 80,
      protectBusySandboxes: true,
    });
    assert.equal(rebal.planned.length, 1);
    assert.equal(rebal.planned[0]?.reason, "overcommitted");
    assert.deepEqual(rebal.overcommitted_nodes, ["seed-1"]);

    const claimed = await client.claimPending();
    assert.equal(claimed.assigned.length, 1);

    const reconciled = await client.reconcileAutoscaler({ dryRun: true, nowUnixMs: 12_345 });
    assert.equal(reconciled.skipped_lease_held, false);
    assert.equal(reconciled.decision.scale_up_count, 1);
    assert.deepEqual(reconciled.decision.scale_up_roles, ["burst"]);
  } finally {
    await mock.close();
  }
});

test("Wave 8 multi-pool create, getIngressRoute, getPreviewUrl, and getVncUrl", async () => {
  const mock = await startMockControlServer();
  try {
    await using sb = await Sandbox.create({
      endpoint: mock.endpoint,
      token: "test-token",
      tenant: "acme",
      sandboxId: "sb-gui",
      pool: "gcp-us",
    });

    const route = await sb.client.getIngressRoute("sb-gui");
    assert.equal(route.sandbox, "sb-gui");
    assert.equal(route.pool, "gcp-us");
    assert.equal(route.observed, "running");

    const preview = await sb.getPreviewUrl(3000, { path: "/app", ttlSecs: 600 });
    assert.equal(preview.host, "3000-sb-gui.gcp-us.mabox.dev");
    assert.equal(preview.pool, "gcp-us");
    assert.equal(preview.port, 3000);
    assert.equal(
      preview.url,
      "https://3000-sb-gui.gcp-us.mabox.dev/app?mabox_token=v1.mock.3000",
    );

    const vnc = await sb.getVncUrl();
    assert.equal(vnc.host, "6080-sb-gui.gcp-us.mabox.dev");
    assert.equal(vnc.port, 6080);
    assert.equal(
      vnc.url,
      "https://6080-sb-gui.gcp-us.mabox.dev/vnc.html?mabox_token=v1.mock.6080",
    );
  } finally {
    await mock.close();
  }
});

test("Wave 9 zero-DB edge data plane exec, stream, native fs, listEdges, createAgentToken, and getPtyUrl", async () => {
  const mockControl = await startMockControlServer();
  const edgeRequests: Array<{ method: string; url: string; auth: string | undefined }> = [];
  const edgeFs = new Map<string, Buffer>();

  const edgeServer = createServer(async (req, res) => {
    const method = req.method ?? "GET";
    const parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    const pathname = parsedUrl.pathname;
    edgeRequests.push({ method, url: pathname, auth: req.headers.authorization });

    if (req.headers.authorization !== "Bearer edge-agent-tok") {
      sendJson(res, 403, { error: "unauthorized" });
      return;
    }

    if (method === "POST" && pathname === "/_mabox/agent/sb-edge/exec/stream") {
      const body = await readJson(req);
      const program = String(body.program);
      res.writeHead(200, {
        "content-type": "application/x-ndjson",
        "x-mabox-data-plane": "edge-direct",
      });
      res.write(`${JSON.stringify({ kind: "accepted", request_id: body.request_id })}\n`);
      res.write(
        `${JSON.stringify({ kind: "stdout", data: Array.from(Buffer.from(`edge:${program}:1\n`)) })}\n`,
      );
      res.write(
        `${JSON.stringify({ kind: "stdout", data: Array.from(Buffer.from(`edge:${program}:2\n`)) })}\n`,
      );
      res.write(`${JSON.stringify({ kind: "finished", exit_code: 0 })}\n`);
      res.end();
      return;
    }
    if (method === "POST" && pathname === "/_mabox/agent/sb-edge/fs/write") {
      const body = await readJson(req);
      const bytes = Buffer.from(String(body.data_base64 ?? ""), "base64");
      edgeFs.set(String(body.path), bytes);
      sendJson(res, 200, { bytes: bytes.length });
      return;
    }
    if (method === "POST" && pathname === "/_mabox/agent/sb-edge/fs/read") {
      const body = await readJson(req);
      const bytes = edgeFs.get(String(body.path)) ?? Buffer.alloc(0);
      sendJson(res, 200, {
        data: Array.from(bytes),
        data_base64: bytes.toString("base64"),
        text: bytes.toString("utf8"),
        truncated: false,
      });
      return;
    }
    if (method === "POST" && pathname === "/_mabox/agent/sb-edge/fs/stat") {
      const body = await readJson(req);
      const bytes = edgeFs.get(String(body.path));
      sendJson(res, 200, {
        exists: Boolean(bytes),
        is_dir: false,
        is_file: Boolean(bytes),
        size_bytes: bytes?.length ?? 0,
        mode: 0o644,
      });
      return;
    }
    if (method === "POST" && pathname === "/_mabox/agent/sb-edge/fs/list") {
      const entries = Array.from(edgeFs.entries()).map(([k, v]) => ({
        name: k.split("/").pop() ?? k,
        is_dir: false,
        is_file: true,
        size_bytes: v.length,
        mode: 0o644,
      }));
      sendJson(res, 200, { entries });
      return;
    }
    sendJson(res, 404, { error: "not found" });
  });

  await new Promise<void>((resolve) => edgeServer.listen(0, "127.0.0.1", resolve));
  const edgeAddress = edgeServer.address() as AddressInfo;
  const edgeEndpoint = `http://127.0.0.1:${edgeAddress.port}`;

  try {
    await using sb = await Sandbox.create({
      endpoint: mockControl.endpoint,
      token: "test-token",
      edgeEndpoint,
      edgeToken: "edge-agent-tok",
      tenant: "acme",
      sandboxId: "sb-edge",
      pool: "gcp-us",
    });

    const controlExecsBefore = mockControl.recordedRequests.filter((r) => r.url === "/v1/exec").length;

    // 1) Direct edge streaming exec (ZERO control-plane /v1/exec calls!)
    const lines: string[] = [];
    for await (const line of sb.exec(["pytest", "-q"]).lines()) {
      lines.push(line);
    }
    assert.deepEqual(lines, ["edge:pytest:1", "edge:pytest:2"]);

    // 2) Await edge exec resolves full ExecResult
    const awaited = await sb.exec(["echo", "direct"]);
    assert.equal(awaited.ok, true);
    assert.equal(awaited.text(), "edge:echo:1\nedge:echo:2\n");

    // 3) Native edge fs write/stat/read/list without spawning /bin/sh!
    await sb.fs.writeFile("/workspace/hello.txt", "zero-db-edge", { createParents: true });
    const st = await sb.fs.stat("/workspace/hello.txt");
    assert.equal(st.exists, true);
    assert.equal(st.sizeBytes, 12);
    assert.equal(await sb.fs.readText("/workspace/hello.txt"), "zero-db-edge");
    const listed = await sb.fs.listDir("/workspace");
    assert.equal(listed[0]?.name, "hello.txt");

    // Verify ZERO /v1/exec DB writes hit the control plane!
    const controlExecsAfter = mockControl.recordedRequests.filter((r) => r.url === "/v1/exec").length;
    assert.equal(controlExecsAfter, controlExecsBefore);
    assert.ok(edgeRequests.length >= 6);

    // 4) Interactive PTY WebSocket URL builder + dynamic edge discovery & agent token
    assert.equal(
      sb.getPtyUrl({ program: "/bin/bash", args: ["-i"], cwd: "/workspace", mode: "text" }),
      `ws://127.0.0.1:${edgeAddress.port}/_mabox/agent/sb-edge/pty?program=%2Fbin%2Fbash&arg=-i&cwd=%2Fworkspace&mode=text`,
    );
    const edges = await sb.client.listEdges("gcp-us");
    assert.equal(edges.length, 1);
    assert.equal(edges[0]?.edge_id, "edge-us-1");
    const agentTok = await sb.client.createAgentToken("sb-edge", { ttlSecs: 300 });
    assert.equal(agentTok.scope, "agent");
    assert.equal(agentTok.token, "v1.agent.sb-edge");
  } finally {
    edgeServer.closeAllConnections();
    await new Promise<void>((resolve, reject) => edgeServer.close((e) => (e ? reject(e) : resolve())));
    await mockControl.close();
  }
});

test("MaboxClient defaults to local mabox dev endpoint and respects MABOX_ENDPOINT env", () => {
  const prevEndpoint = process.env.MABOX_ENDPOINT;
  const prevToken = process.env.MABOX_CONTROL_API_TOKEN;
  const prevTenant = process.env.MABOX_TENANT;
  try {
    delete process.env.MABOX_ENDPOINT;
    delete process.env.MABOX_CONTROL_API_TOKEN;
    delete process.env.MABOX_TENANT;
    const localDefault = new MaboxClient();
    assert.equal(localDefault.endpoint, "http://127.0.0.1:8080");
    assert.equal(localDefault.tenant, "default");
    assert.equal(localDefault.token, undefined);

    process.env.MABOX_ENDPOINT = "https://cloud.mabox.example/";
    process.env.MABOX_CONTROL_API_TOKEN = "cloud-secret-tok";
    process.env.MABOX_TENANT = "prod-tenant";
    const fromEnv = new MaboxClient();
    assert.equal(fromEnv.endpoint, "https://cloud.mabox.example");
    assert.equal(fromEnv.token, "cloud-secret-tok");
    assert.equal(fromEnv.tenant, "prod-tenant");
  } finally {
    if (prevEndpoint === undefined) delete process.env.MABOX_ENDPOINT;
    else process.env.MABOX_ENDPOINT = prevEndpoint;
    if (prevToken === undefined) delete process.env.MABOX_CONTROL_API_TOKEN;
    else process.env.MABOX_CONTROL_API_TOKEN = prevToken;
    if (prevTenant === undefined) delete process.env.MABOX_TENANT;
    else process.env.MABOX_TENANT = prevTenant;
  }
});

test("Template builder, CRUD, Sandbox.create({ template }) isolation, and fork policyOverride", async () => {
  const mock = await startMockControlServer();
  try {
    const built = await Template.fromImage("python:3.12-slim")
      .runCmd("pip install pandas numpy")
      .env({ PYTHONUNBUFFERED: "1" })
      .workdir("/workspace")
      .copy("/workspace/hello.py", "print('hi')\n", { mode: 0o644 })
      .startCmd("python3 -m http.server 8000")
      .readyCmd("curl -sf http://127.0.0.1:8000/")
      .allowBuildHosts(["pypi.org", "files.pythonhosted.org"])
      .registryAuth("env://GHCR_AUTH")
      .resources({ vcpuCount: 2, memoryMib: 1024, diskSizeMib: 2048 })
      .arch("amd64")
      .pool("gcp-us")
      .build("py-ds", {
        endpoint: mock.endpoint,
        token: "test-token",
        tenant: "acme",
        alias: "python-ds",
      });

    assert.equal(built.template_id, "py-ds");
    assert.equal(built.status, "ready");
    assert.equal(built.alias, "python-ds");

    const postReq = mock.recordedRequests.find((r) => r.url === "/v1/templates");
    assert.ok(postReq);
    const spec = postReq.body.spec as Record<string, unknown>;
    assert.equal(spec.base_image, "python:3.12-slim");
    assert.equal(spec.registry_auth_ref, "env://GHCR_AUTH");
    assert.deepEqual(spec.build_network_allowed_hosts, ["pypi.org", "files.pythonhosted.org"]);
    assert.equal((spec.steps as unknown[]).length, 6);

    const listed = await Template.list({
      endpoint: mock.endpoint,
      token: "test-token",
      tenant: "acme",
    });
    assert.equal(listed.length, 1);
    assert.equal(listed[0]?.template_id, "py-ds");

    const fetched = await Template.get("python-ds", {
      endpoint: mock.endpoint,
      token: "test-token",
      tenant: "acme",
    });
    assert.equal(fetched.template_id, "py-ds");

    // Launch sandbox from template alias with completely air-gapped runtime policy.
    await using sb = await Sandbox.create({
      endpoint: mock.endpoint,
      token: "test-token",
      tenant: "acme",
      sandboxId: "sb-from-tmpl",
      template: "python-ds",
      network: denyAllNetwork(),
    });
    assert.equal(sb.record.image_ref, `cas://${"a".repeat(64)}`);
    assert.equal(sb.policy.template, "py-ds");
    assert.equal(sb.policy.network?.default_egress, "Deny");
    assert.deepEqual(sb.policy.network?.allowed_hosts, []);

    // Pause and fork with a decoupled policy override.
    const cp = await sb.pause("cp-fork-override");
    await using child = await cp.fork({
      sandboxId: "sb-forked-override",
      policyOverride: {
        network: allowHosts(["api.github.com"]),
      },
    });
    assert.deepEqual(child.policy.network?.allowed_hosts, ["api.github.com"]);
    const forkReq = mock.recordedRequests.find(
      (r) => r.url === "/v1/command" && r.body.op === "fork",
    );
    assert.ok(forkReq?.body.policy_override);

    const deleted = await Template.delete("py-ds", {
      endpoint: mock.endpoint,
      token: "test-token",
      tenant: "acme",
    });
    assert.equal(deleted.template_id, "py-ds");
    const afterDelete = await Template.list({
      endpoint: mock.endpoint,
      token: "test-token",
      tenant: "acme",
    });
    assert.equal(afterDelete.length, 0);
  } finally {
    await mock.close();
  }
});

test("Issue #6 snapshot management API: list, historical fork/restore by checkpoint_id, pin 409, and delete", async () => {
  const mock = await startMockControlServer();
  try {
    await using sb = await Sandbox.create({
      endpoint: mock.endpoint,
      token: "test-token",
      tenant: "acme",
      sandboxId: "sb-snap",
    });

    const cp1 = await sb.checkpoint("cp-1");
    const cp2 = await sb.checkpoint("cp-2");

    const listed = await sb.listCheckpoints();
    assert.deepEqual(
      listed.map((c) => c.checkpoint_id).sort(),
      ["cp-1", "cp-2"],
    );
    const fetched = await sb.getCheckpoint("cp-1");
    assert.equal(fetched.status, "active");
    assert.equal(fetched.sandbox, "sb-snap");

    // Forking the older cp1 handle must send `checkpoint_id: "cp-1"` explicitly!
    await using child = await cp1.fork({ sandboxId: "sb-snap-fork-cp1" });
    assert.equal(child.record.checkpoint?.checkpoint_id, "cp-1");

    // Active child pins cp-1, active parent pins cp-2 -> both must reject DELETE with 409!
    await assert.rejects(
      cp1.delete({ waitMs: 1000 }),
      (err: unknown) => err instanceof Error && err.message.includes("409"),
    );
    await assert.rejects(
      cp2.delete({ waitMs: 1000 }),
      (err: unknown) => err instanceof Error && err.message.includes("409"),
    );

    // Destroy child so cp-1 is unpinned while parent moves back to cp-1 via explicit restore!
    await child.destroy();
    const rolledBack = await sb.restore("cp-1");
    assert.equal(rolledBack.checkpoint?.checkpoint_id, "cp-1");

    // Now cp-2 is no longer pinned -> deleting cp-2 succeeds cleanly!
    const deleted = await sb.deleteCheckpoint("cp-2", { waitMs: 1000 });
    assert.equal(deleted.deleted, true);
    assert.equal(deleted.status, "deleted");

    const remaining = await sb.listCheckpoints();
    assert.deepEqual(
      remaining.map((c) => c.checkpoint_id),
      ["cp-1"],
    );
  } finally {
    await mock.close();
  }
});

test("sandbox diskSizeMib and Mount.memory() policy wiring", async () => {
  const mock = await startMockControlServer();
  try {
    await using sb = await Sandbox.create({
      endpoint: mock.endpoint,
      token: "test-token",
      tenant: "acme",
      sandboxId: "sb-disk-sdk",
      diskSizeMib: 4096,
      mounts: {
        "/scratch": Mount.memory(),
      },
    });
    assert.equal(sb.policy.disk_size_mib, 4096);
    const createReq = mock.recordedRequests.find(
      (r) => r.url === "/v1/command" && r.body.op === "create",
    );
    assert.equal((createReq?.body.spec as Record<string, unknown>)?.disk_size_mib, 4096);
    await sb.destroy();
  } finally {
    await mock.close();
  }
});

test("Issue #8 multi-tenant API keys CRUD and tenant quotas via MaboxClient", async () => {
  const mock = await startMockControlServer();
  try {
    const admin = new MaboxClient({
      endpoint: mock.endpoint,
      token: "test-token",
      tenant: "acme",
    });

    const created = await admin.createApiKey({
      keyId: "acme-ci",
      tenant: "acme",
      role: "builder",
      description: "CI template builder",
      expiresInSecs: 3600,
    });
    assert.equal(created.key.key_id, "acme-ci");
    assert.equal(created.key.tenant, "acme");
    assert.equal(created.key.role, "builder");
    assert.equal(created.key.revoked, false);
    assert.ok(created.plaintext_token.startsWith("mbx_acme-ci."));

    const listed = await admin.listApiKeys({ tenant: "acme" });
    assert.equal(listed.length, 1);
    assert.equal(listed[0]?.key_id, "acme-ci");

    const quotas = await admin.getQuotas({ tenant: "acme" });
    assert.equal(quotas.tenant, "acme");
    assert.equal(quotas.limits.max_concurrent_builds, 4);
    assert.equal(quotas.limits.rate_limit_rps, 50);
    assert.equal(quotas.usage.egress_bytes, 2048);

    const revoked = await admin.revokeApiKey("acme-ci");
    assert.equal(revoked.revoked, true);
    assert.equal(revoked.key.revoked, true);
  } finally {
    await mock.close();
  }
});

test("ADR-012 native release, rollout, and node lifecycle client API", async () => {
  const recorded: Array<{ method: string; url: string; body: unknown }> = [];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const body = raw ? JSON.parse(raw) : undefined;
      recorded.push({ method: req.method ?? "GET", url: req.url ?? "", body });
      res.setHeader("content-type", "application/json");
      if (req.method === "GET" && req.url === "/v1/version") {
        res.end(
          JSON.stringify({
            release_id: "2026.12.03-v2",
            version: "0.1.0",
            git_sha: "abc1234",
            schema_version: 2,
            min_protocol_version: 1,
            max_protocol_version: 2,
            draining: false,
          }),
        );
        return;
      }
      if (req.method === "POST" && req.url === "/v1/nodes/node-1/cordon") {
        res.end(JSON.stringify({ id: "node-1", pool: "default", lifecycle_state: "cordoned", schedulable: false }));
        return;
      }
      if (req.method === "POST" && req.url === "/v1/releases") {
        res.end(JSON.stringify(body));
        return;
      }
      if (req.method === "POST" && req.url === "/v1/rollouts") {
        res.end(
          JSON.stringify({
            rollout_id: "ro-sdk-1",
            pool: "default",
            from_release_id: "v1",
            target_release_id: "2026.12.03-v2",
            requested_strategy: "auto",
            effective_strategy: "surge_and_drain",
            phase: "schema_expand",
            status: "running",
            waves: [],
            current_wave_index: 0,
            slo_guardrails: {},
            auto_promote: true,
            auto_rollback: true,
            max_surge: 1,
            drain_deadline_ms: 60_000,
            created_unix_ms: 1000,
            updated_unix_ms: 1000,
          }),
        );
        return;
      }
      if (req.method === "POST" && req.url === "/v1/rollouts/ro-sdk-1/rollback") {
        res.end(
          JSON.stringify({
            rollout: { rollout_id: "ro-sdk-1", status: "rolled_back" },
            uncordoned_old_nodes: ["node-1"],
            cordoned_new_nodes: ["node-2"],
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: "not found" }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(address && typeof address === "object");
  const client = new MaboxClient({
    endpoint: `http://127.0.0.1:${address.port}`,
    token: "admin-tok",
    tenant: "acme",
  });
  try {
    const version = await client.getVersion();
    assert.equal(version.schema_version, 2);
    assert.equal(version.release_id, "2026.12.03-v2");

    const cordoned = await client.cordonNode("node-1", "upgrade");
    assert.equal(cordoned.lifecycle_state, "cordoned");

    const rel = await client.registerRelease({
      release_id: "2026.12.03-v2",
      git_sha: "abc1234",
      runtime_compat: { compat_class_id: "compat-v2" },
    });
    assert.equal(rel.release_id, "2026.12.03-v2");

    const ro = await client.startRollout({
      pool: "default",
      targetReleaseId: "2026.12.03-v2",
      strategy: "auto",
    });
    assert.equal(ro.rollout_id, "ro-sdk-1");
    assert.equal(ro.effective_strategy, "surge_and_drain");

    const rb = await client.rollbackRollout("ro-sdk-1", "canary alert");
    assert.equal(rb.rollout.status, "rolled_back");
    assert.deepEqual(rb.uncordoned_old_nodes, ["node-1"]);
    assert.deepEqual(rb.cordoned_new_nodes, ["node-2"]);
    assert.equal(recorded.length, 5);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("Issue #9 TAP/virtio-net policy builders (tapNetwork, netRule) and air-gapped default", () => {
  const airgapped = buildPolicyWire({
    network: allowHosts(["api.github.com"]),
  });
  assert.equal(airgapped.network?.mode, undefined);

  const wire = buildPolicyWire({
    network: tapNetwork({
      rules: [
        netRule({ cidr: "140.82.112.0/20", protocol: "tcp", port: 22 }),
        netRule({
          direction: "Ingress",
          action: "Allow",
          cidr: "203.0.113.0/24",
          protocol: "tcp",
          portStart: 8000,
          portEnd: 8080,
        }),
      ],
      allowedHosts: ["api.github.com"],
    }),
    secrets: {
      GITHUB_TOKEN: Secret.fromRef("env://GITHUB_TOKEN", ["api.github.com"]),
    },
  });
  assert.equal(wire.network?.mode, "tap");
  assert.equal(wire.network?.default_egress, "Deny");
  assert.equal(wire.network?.default_ingress, "Deny");
  assert.deepEqual(wire.network?.rules, [
    {
      direction: "Egress",
      action: "Allow",
      cidr: "140.82.112.0/20",
      port_start: 22,
      port_end: 22,
      protocol: "tcp",
    },
    {
      direction: "Ingress",
      action: "Allow",
      cidr: "203.0.113.0/24",
      port_start: 8000,
      port_end: 8080,
      protocol: "tcp",
    },
  ]);
  assert.deepEqual(wire.network?.allowed_hosts, ["api.github.com"]);
});

test("Issue #10 live streaming exec, ExecProcess.signal/cancel/kill, direct control-plane binary fs, and tar archives", async () => {
  const binaryFs = new Map<string, Uint8Array>();
  const uploadedArchives = new Map<string, Uint8Array>();
  const signalsReceived: Array<{ opId: string; signal: string }> = [];
  const execCalls: Array<{ program: string; wait_ms: unknown }> = [];
  let rev = 2;
  let observed = "Running";

  const server = createServer(async (req, res) => {
    const method = req.method ?? "GET";
    const urlObj = new URL(req.url ?? "/", "http://127.0.0.1");
    const pathname = urlObj.pathname;

    if (req.headers.authorization !== "Bearer test-token") {
      sendJson(res, 401, { error: "unauthorized" });
      return;
    }

    if (method === "GET" && pathname === "/v1/state") {
      sendJson(res, 200, { nodes: [{ id: "node-1", capacity_cpu: 4, capacity_memory_mib: 8192 }] });
      return;
    }

    if (method === "GET" && pathname.startsWith("/v1/operation/")) {
      sendJson(res, 200, { operation: { phase: "Succeeded", error: null }, result: null });
      return;
    }

    if (method === "POST" && pathname === "/v1/command") {
      const body = await readJson(req);
      const op = String(body.op);
      if (op === "destroy") {
        observed = "Stopped";
      } else if (op === "assign") {
        observed = "Running";
      }
      const record = {
        tenant: "acme",
        sandbox: "sb-i10",
        image_ref: "/rootfs.ext4",
        desired: observed,
        observed,
        runtime_generation: 1,
        fence_token: 1,
        assigned_node: observed === "Stopped" ? null : "node-1",
        checkpoint: null,
        revision: rev,
        last_activity_unix_ms: Date.now(),
        lease: {
          expires_at_unix_ms: Date.now() + 60_000,
          hard_deadline_unix_ms: Date.now() + 300_000,
          renewal_window_ms: 30_000,
        },
        policy: {},
      };
      if (op === "get") {
        sendJson(res, 200, record);
        return;
      }
      rev += 1;
      sendJson(res, 200, { operation_id: `op-${rev}`, replayed: false, sandbox: record });
      return;
    }

    // Native control-plane binary FS endpoints (ZERO /v1/exec shell invocations)
    if (method === "PUT" && pathname === "/v1/sandboxes/sb-i10/fs") {
      const target = urlObj.searchParams.get("path") ?? "";
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const data = new Uint8Array(Buffer.concat(chunks));
      binaryFs.set(target, data);
      sendJson(res, 200, { bytes: data.length });
      return;
    }
    if (method === "GET" && pathname === "/v1/sandboxes/sb-i10/fs") {
      const target = urlObj.searchParams.get("path") ?? "";
      const data = binaryFs.get(target);
      if (!data) {
        sendJson(res, 400, { error: `No such file: ${target}` });
        return;
      }
      res.writeHead(200, { "content-type": "application/octet-stream" });
      res.end(Buffer.from(data));
      return;
    }
    if (method === "GET" && pathname === "/v1/sandboxes/sb-i10/fs/stat") {
      const target = urlObj.searchParams.get("path") ?? "";
      const data = binaryFs.get(target);
      sendJson(res, 200, {
        exists: Boolean(data),
        is_dir: false,
        is_file: Boolean(data),
        size_bytes: data?.length ?? 0,
        mode: 0o644,
      });
      return;
    }
    if (method === "GET" && pathname === "/v1/sandboxes/sb-i10/fs/list") {
      const dir = (urlObj.searchParams.get("path") ?? "").replace(/\/+$/, "");
      const entries = [...binaryFs.entries()]
        .filter(([k]) => k.startsWith(`${dir}/`))
        .map(([k, v]) => ({
          name: k.slice(dir.length + 1),
          is_dir: false,
          is_file: true,
          size_bytes: v.length,
          mode: 0o644,
        }));
      sendJson(res, 200, { entries });
      return;
    }

    // Streaming tar archive upload & download
    if (method === "PUT" && pathname === "/v1/sandboxes/sb-i10/archive") {
      const destDir = urlObj.searchParams.get("path") ?? "";
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const data = new Uint8Array(Buffer.concat(chunks));
      uploadedArchives.set(destDir, data);
      sendJson(res, 200, { total_bytes: data.length, entries: 3 });
      return;
    }
    if (method === "GET" && pathname === "/v1/sandboxes/sb-i10/archive") {
      const remotePath = urlObj.searchParams.get("path") ?? "";
      const data = uploadedArchives.get(remotePath);
      if (!data) {
        sendJson(res, 400, { error: "archive path not found" });
        return;
      }
      res.writeHead(200, { "content-type": "application/x-tar" });
      res.write(Buffer.from(data.slice(0, Math.floor(data.length / 2))));
      res.write(Buffer.from(data.slice(Math.floor(data.length / 2))));
      res.end();
      return;
    }

    // Exec submit + live chunked NDJSON stream + signal delivery
    if (method === "POST" && pathname === "/v1/exec") {
      const body = await readJson(req);
      execCalls.push({ program: String(body.program), wait_ms: body.wait_ms });
      rev += 1;
      sendJson(res, 200, {
        operation_id: `op-live-${execCalls.length}`,
        replayed: false,
        sandbox: {
          tenant: "acme",
          sandbox: "sb-i10",
          image_ref: "/rootfs.ext4",
          desired: "Running",
          observed: "Running",
          runtime_generation: 1,
          fence_token: 1,
          assigned_node: "node-1",
          checkpoint: null,
          revision: rev,
          last_activity_unix_ms: Date.now(),
          lease: {
            expires_at_unix_ms: Date.now() + 60_000,
            hard_deadline_unix_ms: Date.now() + 300_000,
            renewal_window_ms: 30_000,
          },
          policy: {},
        },
      });
      return;
    }
    if (method === "GET" && pathname.startsWith("/v1/exec/") && pathname.endsWith("/stream")) {
      const opId = decodeURIComponent(
        pathname.slice("/v1/exec/".length, pathname.length - "/stream".length),
      );
      res.writeHead(200, { "content-type": "application/x-ndjson" });
      res.write(`${JSON.stringify({ kind: "accepted", operation_id: opId })}\n`);
      res.write(
        `${JSON.stringify({ kind: "stdout", data: Array.from(Buffer.from("chunk-alpha\n")) })}\n`,
      );
      setTimeout(() => {
        res.write(
          `${JSON.stringify({ kind: "stdout", data: Array.from(Buffer.from("chunk-beta\n")) })}\n`,
        );
        res.write(`${JSON.stringify({ kind: "finished", exit_code: 0 })}\n`);
        res.end();
      }, 20);
      return;
    }
    if (method === "POST" && pathname.startsWith("/v1/exec/") && pathname.endsWith("/signal")) {
      const opId = decodeURIComponent(
        pathname.slice("/v1/exec/".length, pathname.length - "/signal".length),
      );
      const body = await readJson(req);
      const signal = String(body.signal ?? "SIGTERM");
      signalsReceived.push({ opId, signal });
      sendJson(res, 200, {
        operation_id: opId,
        signal,
        delivered: true,
        pid: 4242,
        already_finished: false,
        error: null,
      });
      return;
    }

    sendJson(res, 404, { error: `unhandled ${method} ${pathname}` });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address() as AddressInfo;
  const endpoint = `http://127.0.0.1:${address.port}`;

  try {
    await using sb = await Sandbox.create({
      endpoint,
      token: "test-token",
      tenant: "acme",
      sandboxId: "sb-i10",
    });

    // 1) Direct control-plane binary FS works with ZERO `/v1/exec` shell calls!
    const payload = new Uint8Array([0x00, 0x01, 0xff, 0x42, 0x6d, 0x62]);
    await sb.fs.writeFile("/workspace/bin.dat", payload, { createParents: true, mode: 0o600 });
    const readBack = await sb.fs.readFile("/workspace/bin.dat");
    assert.deepEqual(readBack, payload);
    const stat = await sb.fs.stat("/workspace/bin.dat");
    assert.equal(stat.exists, true);
    assert.equal(stat.sizeBytes, payload.length);
    const dir = await sb.fs.listDir("/workspace");
    assert.equal(dir.length, 1);
    assert.equal(dir[0]?.name, "bin.dat");
    assert.equal(execCalls.length, 0, "direct control-plane FS must not spawn /bin/sh via /v1/exec");

    // 2) Streaming tar archive upload & download
    const fakeTar = new Uint8Array(1024).fill(0x55);
    const upRes = await sb.fs.uploadArchive("/workspace/bundle", fakeTar, {
      createParents: true,
    });
    assert.equal(upRes.totalBytes, fakeTar.length);
    assert.equal(upRes.entries, 3);
    const downTar = await sb.fs.downloadArchive("/workspace/bundle");
    assert.deepEqual(downTar, fakeTar);

    // 3) Live chunked streaming sets wait_ms=0 automatically when consuming `.lines()`
    const proc = sb.exec(["stream-chunks"]);
    const lines: string[] = [];
    for await (const line of proc.lines()) {
      lines.push(line);
    }
    assert.deepEqual(lines, ["chunk-alpha", "chunk-beta"]);
    assert.equal(execCalls[0]?.wait_ms, 0);

    // 4) ExecProcess.signal(), cancel(), kill(), and sb.signalExec()
    const longProc = sb.exec(["sleep", "60"], { stream: true });
    const sigTerm = await longProc.signal("SIGTERM");
    assert.equal(sigTerm.delivered, true);
    assert.equal(sigTerm.pid, 4242);
    assert.equal(sigTerm.signal, "SIGTERM");

    const sigKill = await longProc.kill("SIGKILL");
    assert.equal(sigKill.delivered, true);
    assert.equal(sigKill.signal, "SIGKILL");

    const sigInt = await sb.signalExec(sigTerm.operation_id, "SIGINT");
    assert.equal(sigInt.delivered, true);
    assert.equal(sigInt.signal, "SIGINT");

    assert.deepEqual(
      signalsReceived.map((s) => s.signal),
      ["SIGTERM", "SIGKILL", "SIGINT"],
    );
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
  }
});

test("Issue #11 sandbox labels and paginated listSandboxes / listOperations", async () => {
  const seenUrls: string[] = [];
  const createBodies: Array<Record<string, unknown>> = [];

  const allSandboxes = [
    {
      tenant: "acme",
      sandbox: "sb-1",
      image_ref: "/rootfs.ext4",
      desired: "Running",
      observed: "Running",
      runtime_generation: 1,
      fence_token: 1,
      assigned_node: "kvm-1",
      checkpoint: null,
      revision: 2,
      last_activity_unix_ms: 1000,
      lease: { expires_at_unix_ms: 9000, hard_deadline_unix_ms: 99000, renewal_window_ms: 30000 },
      policy: { labels: { env: "prod", team: "infra" } },
    },
    {
      tenant: "acme",
      sandbox: "sb-2",
      image_ref: "/rootfs.ext4",
      desired: "Running",
      observed: "Running",
      runtime_generation: 1,
      fence_token: 1,
      assigned_node: "kvm-1",
      checkpoint: null,
      revision: 2,
      last_activity_unix_ms: 2000,
      lease: { expires_at_unix_ms: 9000, hard_deadline_unix_ms: 99000, renewal_window_ms: 30000 },
      policy: { labels: { env: "prod", team: "infra" } },
    },
  ];
  const allOps = [
    {
      id: "op-1",
      kind: "Exec",
      tenant: "acme",
      sandbox: "sb-1",
      phase: "Succeeded",
      generation: 1,
      fence_token: 1,
      error: null,
    },
    {
      id: "op-2",
      kind: "Exec",
      tenant: "acme",
      sandbox: "sb-1",
      phase: "Succeeded",
      generation: 1,
      fence_token: 1,
      error: null,
    },
  ];

  const server = createServer(async (req, res) => {
    const method = req.method ?? "GET";
    const fullUrl = req.url ?? "/";
    const parsedUrl = new URL(fullUrl, "http://127.0.0.1");
    seenUrls.push(`${method} ${fullUrl}`);

    if (method === "GET" && parsedUrl.pathname === "/v1/nodes") {
      sendJson(res, 200, {
        nodes: [{ id: "kvm-1", available_cpu: 8, available_memory_mib: 8192, schedulable: true }],
      });
      return;
    }
    if (method === "GET" && parsedUrl.pathname === "/v1/sandboxes") {
      const limit = Number(parsedUrl.searchParams.get("limit") ?? "50");
      const cursor = parsedUrl.searchParams.get("cursor");
      const start = cursor === "cur-sb-1" ? 1 : 0;
      const slice = allSandboxes.slice(start, start + limit);
      const nextCursor = start + limit < allSandboxes.length ? "cur-sb-1" : null;
      sendJson(res, 200, { sandboxes: slice, next_cursor: nextCursor });
      return;
    }
    if (method === "GET" && parsedUrl.pathname === "/v1/operations") {
      const limit = Number(parsedUrl.searchParams.get("limit") ?? "50");
      const cursor = parsedUrl.searchParams.get("cursor");
      const start = cursor === "cur-op-1" ? 1 : 0;
      const slice = allOps.slice(start, start + limit);
      const nextCursor = start + limit < allOps.length ? "cur-op-1" : null;
      sendJson(res, 200, { operations: slice, next_cursor: nextCursor });
      return;
    }
    if (
      method === "GET" &&
      (parsedUrl.pathname.startsWith("/v1/operation/") ||
        parsedUrl.pathname.startsWith("/v1/operations/"))
    ) {
      sendJson(res, 200, { operation: { phase: "Succeeded", error: null } });
      return;
    }
    if (method === "POST" && parsedUrl.pathname === "/v1/command") {
      const body = await readJson(req);
      if (body.op === "create") {
        createBodies.push(body);
        sendJson(res, 200, {
          operation_id: "op-create-lbl",
          replayed: false,
          sandbox: allSandboxes[0],
        });
        return;
      }
      if (body.op === "get") {
        sendJson(res, 200, allSandboxes[0]);
        return;
      }
      if (body.op === "destroy") {
        allSandboxes[0]!.observed = "Stopped";
        allSandboxes[0]!.desired = "Stopped";
      }
      sendJson(res, 200, { operation_id: "op-cmd", replayed: false, sandbox: allSandboxes[0] });
      return;
    }
    sendJson(res, 404, { error: "not found" });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address() as AddressInfo;
  const endpoint = `http://127.0.0.1:${address.port}`;

  try {
    const wire = buildPolicyWire({ labels: { env: "prod", team: "infra" } });
    assert.deepEqual(wire.labels, { env: "prod", team: "infra" });

    await using sb = await Sandbox.create({
      endpoint,
      token: "test-token",
      tenant: "acme",
      sandboxId: "sb-1",
      labels: { env: "prod", team: "infra" },
    });
    assert.deepEqual(sb.policy.labels, { env: "prod", team: "infra" });
    assert.deepEqual(createBodies[0]?.labels, { env: "prod", team: "infra" });

    const client = new MaboxClient({ endpoint, token: "test-token", tenant: "acme" });
    const page1 = await client.listSandboxes({
      tenant: "acme",
      status: "running",
      node: "kvm-1",
      labels: { env: "prod", team: "infra" },
      limit: 1,
    });
    assert.equal(page1.sandboxes.length, 1);
    assert.equal(page1.sandboxes[0]?.sandbox, "sb-1");
    assert.equal(page1.next_cursor, "cur-sb-1");

    const page2 = await client.listSandboxes({
      tenant: "acme",
      status: "running",
      node: "kvm-1",
      labels: { env: "prod", team: "infra" },
      limit: 1,
      cursor: page1.next_cursor ?? undefined,
    });
    assert.equal(page2.sandboxes.length, 1);
    assert.equal(page2.sandboxes[0]?.sandbox, "sb-2");
    assert.equal(page2.next_cursor, null);

    assert.ok(
      seenUrls.some(
        (u) =>
          u.startsWith("GET /v1/sandboxes?") &&
          u.includes("status=running") &&
          u.includes("node=kvm-1") &&
          u.includes("label=env%3Dprod") &&
          u.includes("label=team%3Dinfra") &&
          u.includes("limit=1"),
      ),
      `unexpected sandbox list URLs: ${seenUrls.join(", ")}`,
    );

    const ops1 = await client.listOperations({
      tenant: "acme",
      sandbox: "sb-1",
      kind: "exec",
      phase: "succeeded",
      limit: 1,
    });
    assert.equal(ops1.operations.length, 1);
    assert.equal(ops1.operations[0]?.id, "op-1");
    assert.equal(ops1.next_cursor, "cur-op-1");

    const ops2 = await client.listOperations({
      tenant: "acme",
      sandbox: "sb-1",
      kind: "exec",
      phase: "succeeded",
      limit: 1,
      cursor: ops1.next_cursor ?? undefined,
    });
    assert.equal(ops2.operations.length, 1);
    assert.equal(ops2.operations[0]?.id, "op-2");
    assert.equal(ops2.next_cursor, null);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
  }
});

test("Template.autoPrewarm, prewarm, and prewarmStatus wire CHBL pre-warm API", async () => {
  const mock = await startMockControlServer();
  try {
    const builder = Template.fromImage("python:3.12-slim")
      .runCmd("pip install numpy")
      .autoPrewarm(true, 3);
    const spec = builder.toSpec();
    assert.equal(spec.auto_prewarm, true);
    assert.equal(spec.prewarm_replicas, 3);

    await builder.build("py-prewarm", {
      endpoint: mock.endpoint,
      token: "test-token",
      tenant: "acme",
    });

    const prewarmed = await Template.prewarm("py-prewarm", {
      endpoint: mock.endpoint,
      token: "test-token",
      tenant: "acme",
      targetNodes: 2,
      waitMs: 5000,
    });
    assert.equal(prewarmed.ready, true);
    assert.deepEqual(prewarmed.chbl_home_order, ["node-1", "node-2"]);
    assert.deepEqual(prewarmed.warm_nodes, ["node-1", "node-2"]);

    const status = await Template.prewarmStatus("py-prewarm", {
      endpoint: mock.endpoint,
      token: "test-token",
      tenant: "acme",
    });
    assert.equal(status.heat_launches_15m, 5);
    assert.equal(status.desired_auto_replicas, 2);
    assert.ok(
      mock.recordedRequests.some(
        (r) => r.method === "POST" && r.url.includes("/v1/templates/py-prewarm/prewarm") && r.url.includes("wait_ms=5000"),
      ),
    );
  } finally {
    await mock.close();
  }
});

test("Template.fromTemplate and build({ baseTemplateId }) wire incremental baking", async () => {
  const mock = await startMockControlServer();
  try {
    const inc = Template.fromTemplate("app-base")
      .runCmd("pip install httpx")
      .allowBuildHosts("pypi.org");
    const spec = inc.toSpec();
    assert.equal(spec.base_template_id, "app-base");
    assert.equal(spec.base_image, "");

    const built = await inc.build("app-v2", {
      endpoint: mock.endpoint,
      token: "test-token",
      tenant: "acme",
    });
    assert.equal(built.template_id, "app-v2");
    assert.equal(built.base_template_id, "app-base");

    const viaOpt = await Template.fromImage("python:3.12-slim")
      .runCmd("echo delta")
      .build("app-v3", {
        endpoint: mock.endpoint,
        token: "test-token",
        tenant: "acme",
        baseTemplateId: "app-v2",
      });
    assert.equal(viaOpt.base_template_id, "app-v2");
    const postReq = mock.recordedRequests.find(
      (r) => r.method === "POST" && r.url === "/v1/templates" && (r.body as Record<string, unknown>).template_id === "app-v3",
    );
    assert.ok(postReq);
    assert.equal(
      ((postReq.body as Record<string, unknown>).spec as Record<string, unknown>).base_template_id,
      "app-v2",
    );
  } finally {
    await mock.close();
  }
});

test("buildPolicyWire encodes ephemeral, checkpointDurability, destroy_on_shutdown, and affinityKey", () => {
  const rlPolicy = buildPolicyWire({
    profile: "rl",
    ephemeral: true,
    checkpointDurability: "local_only",
    disruption: "destroy_on_shutdown",
    affinityKey: "swe-django-1234",
  });
  assert.deepEqual(rlPolicy, {
    profile: "rl",
    ephemeral: true,
    checkpoint_durability: "local_only",
    disruption: "destroy_on_shutdown",
    affinity_key: "swe-django-1234",
  });

  const remoteDefault = buildPolicyWire({
    checkpointDurability: "remote",
  });
  assert.deepEqual(remoteDefault, {});
});

test("RestoreMode (memory|disk|auto), VM shape resize, and restore_outcome wire encoding", async () => {
  assert.deepEqual(buildPolicyWire({ restoreMode: "disk" }), { restore_mode: "disk" });
  assert.deepEqual(buildPolicyWire({ restoreMode: "auto" }), { restore_mode: "auto" });
  assert.deepEqual(buildPolicyWire({ restoreMode: "memory" }), {});

  const mock = await startMockControlServer();
  try {
    await using sb = await Sandbox.create({
      endpoint: mock.endpoint,
      token: "test-token",
      tenant: "acme",
      sandboxId: "sb-restore-mode",
      restoreMode: "auto",
    });
    assert.equal(sb.policy.restore_mode, "auto");

    const cp = await sb.checkpoint("cp-rm-1");
    await sb.restore("cp-rm-1", {
      restoreMode: "disk",
      vcpuCount: 8,
      memoryMib: 16384,
      diskSizeMib: 8192,
    });
    const restoreReq = mock.recordedRequests.find(
      (r) => r.url === "/v1/command" && r.body.op === "restore",
    );
    assert.ok(restoreReq);
    assert.equal(restoreReq.body.node_id, "auto");
    assert.equal(restoreReq.body.restore_mode, "disk");
    assert.equal(restoreReq.body.vcpu_count, 8);
    assert.equal(restoreReq.body.memory_mib, 16384);
    assert.equal(restoreReq.body.disk_size_mib, 8192);

    await using child = await cp.fork({
      sandboxId: "sb-fork-disk-resize",
      restoreMode: "disk",
      vcpuCount: 4,
      memoryMib: 4096,
      diskSizeMib: 4096,
    });
    const forkReq = mock.recordedRequests.find(
      (r) => r.url === "/v1/command" && r.body.op === "fork",
    );
    assert.ok(forkReq);
    assert.equal(forkReq.body.restore_mode, "disk");
    assert.equal(forkReq.body.vcpu_count, 4);
    assert.equal(forkReq.body.memory_mib, 4096);
    assert.equal(forkReq.body.disk_size_mib, 4096);
    const assignForkReq = mock.recordedRequests.find(
      (r) =>
        r.url === "/v1/command" &&
        r.body.op === "assign" &&
        r.body.sandbox === "sb-fork-disk-resize",
    );
    assert.equal(assignForkReq?.body.node_id, "auto");
    assert.equal(child.id, "sb-fork-disk-resize");
  } finally {
    await mock.close();
  }
});

test("ADR-020 harness catalog client, policy wiring, and 3-pipe getStdioUrl", async () => {
  assert.deepEqual(buildPolicyWire({ harness: "codex@0.48.0" }), { harness: "codex@0.48.0" });
  assert.equal(STDIO_CHANNELS.STDIN, 0x00);
  assert.equal(STDIO_CHANNELS.STDOUT, 0x01);
  assert.equal(STDIO_CHANNELS.STDERR, 0x02);
  assert.equal(STDIO_CHANNELS.STDIN_EOF, 0x03);
  assert.equal(STDIO_CHANNELS.EXIT, 0x04);
  assert.equal(STDIO_CHANNELS.ERROR, 0x05);

  const manifests = new Map<string, Record<string, unknown>>();
  const srv = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const url = req.url ?? "/";
      res.setHeader("content-type", "application/json");
      if (req.method === "POST" && url === "/v1/harnesses") {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
        manifests.set(`${body.id}@${body.version}`, body);
        res.end(JSON.stringify({ harness: body }));
        return;
      }
      if (req.method === "GET" && url === "/v1/harnesses") {
        res.end(JSON.stringify({ harnesses: [...manifests.values()] }));
        return;
      }
      if (req.method === "GET" && url.startsWith("/v1/harnesses/")) {
        const key = decodeURIComponent(url.slice("/v1/harnesses/".length));
        const found = manifests.get(key);
        res.statusCode = found ? 200 : 404;
        res.end(JSON.stringify(found ? { harness: found } : { error: "not found" }));
        return;
      }
      if (req.method === "DELETE" && url.startsWith("/v1/harnesses/")) {
        const key = decodeURIComponent(url.slice("/v1/harnesses/".length));
        const existed = manifests.delete(key);
        res.statusCode = existed ? 200 : 404;
        res.end(JSON.stringify({ removed: existed ? 1 : 0 }));
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: "not found" }));
    });
  });
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const port = (srv.address() as AddressInfo).port;
  try {
    const client = new MaboxClient({
      endpoint: `http://127.0.0.1:${port}`,
      edgeEndpoint: "https://edge.mabox.dev",
      token: "admin-token",
    });
    const registered = await client.registerHarness({
      id: "codex",
      version: "0.49.0",
      artifacts_by_arch: { "linux/amd64": `cas://${"a".repeat(64)}` },
      acp_command: ["codex-acp"],
    });
    assert.equal(registered.version, "0.49.0");
    assert.equal((await client.listHarnesses()).length, 1);
    assert.equal((await client.getHarness("codex@0.49.0")).id, "codex");
    assert.equal((await client.deleteHarness("codex@0.49.0")).removed, 1);

    const sb = Sandbox.fromRecord(client, {
      tenant: "acme",
      sandbox: "sb-acp",
      image_ref: "/rootfs.ext4",
      desired: "Running",
      observed: "Running",
      runtime_generation: 1,
      fence_token: 1,
      assigned_node: "n1",
      checkpoint: null,
      revision: 1,
      last_activity_unix_ms: 0,
      lease: { expires_at_unix_ms: 1, hard_deadline_unix_ms: 1, renewal_window_ms: 1 },
      policy: {},
    });
    const stdioUrl = sb.getStdioUrl({
      program: "opencode",
      args: ["acp"],
      cwd: "/workspace",
      env: { RUST_LOG: "info" },
    });
    assert.equal(
      stdioUrl,
      "wss://edge.mabox.dev/_mabox/agent/sb-acp/stdio?program=opencode&arg=acp&cwd=%2Fworkspace&env=RUST_LOG%3Dinfo",
    );
  } finally {
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

test("getAttestationPublicKeys fetches active and rotated keys and exec surfaces signed attestation", async () => {
  const sampleAttestation = {
    key_id: "ed25519-0123456789abcdef",
    algorithm: "ed25519",
    payload: {
      schema_version: 1,
      kind: "exec",
      tenant: "acme",
      sandbox_id: "sb-att",
      node_id: "node-1",
      isolation_class: "micro_vm",
      template_digest: "cas:tmpl",
      harness_digest: null,
      input_checkpoint_id: null,
      output_checkpoint_id: null,
      command_digest: "a".repeat(64),
      exit_code: 0,
      oom_killed: false,
      egress_hosts_observed: ["api.github.com"],
      started_at_unix_ms: 1_000,
      finished_at_unix_ms: 1_100,
    },
    payload_sha256: "b".repeat(64),
    signature_base64: "AAAA",
  };
  const keys = [
    {
      key_id: "ed25519-0123456789abcdef",
      algorithm: "ed25519",
      public_key_base64: "BBBB",
      node_id: "node-1",
      created_at_unix_ms: 1_000,
    },
    {
      key_id: "ed25519-fedcba9876543210",
      algorithm: "ed25519",
      public_key_base64: "CCCC",
      node_id: "node-2",
      created_at_unix_ms: 2_000,
    },
  ];
  const srv = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    if (req.method === "GET" && url.pathname === "/v1/attestations/public-keys") {
      const nodeId = url.searchParams.get("node_id");
      const filtered = nodeId ? keys.filter((k) => k.node_id === nodeId) : keys;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ keys: filtered }));
      return;
    }
    if (req.method === "POST" && url.pathname === "/v1/command") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          tenant: "acme",
          sandbox: "sb-att",
          image_ref: "cas:tmpl",
          desired: "Running",
          observed: "Running",
          runtime_generation: 1,
          fence_token: 1,
          assigned_node: "node-1",
          checkpoint: null,
          revision: 2,
          last_activity_unix_ms: 1_000,
          lease: { expires_at_unix_ms: 9_999, hard_deadline_unix_ms: 9_999, renewal_window_ms: 100 },
          policy: {},
        }),
      );
      return;
    }
    if (req.method === "POST" && url.pathname === "/v1/exec") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          operation_id: "op-att-1",
          phase: "Succeeded",
          sandbox: {
            tenant: "acme",
            sandbox: "sb-att",
            image_ref: "cas:tmpl",
            desired: "Running",
            observed: "Running",
            runtime_generation: 1,
            fence_token: 1,
            assigned_node: "node-1",
            checkpoint: null,
            revision: 2,
            last_activity_unix_ms: 1_000,
            lease: { expires_at_unix_ms: 9_999, hard_deadline_unix_ms: 9_999, renewal_window_ms: 100 },
            policy: {},
          },
          result: {
            stdout: Array.from(new TextEncoder().encode("ok\n")),
            stderr: [],
            exit_code: 0,
            attestation: sampleAttestation,
          },
        }),
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address() as AddressInfo;
  try {
    const client = new MaboxClient({ endpoint: `http://127.0.0.1:${port}`, tenant: "acme" });
    const allKeys = await client.getAttestationPublicKeys();
    assert.equal(allKeys.keys.length, 2);
    assert.equal(allKeys.keys[0].key_id, "ed25519-0123456789abcdef");

    const node1Keys = await client.getAttestationPublicKeys({ nodeId: "node-1" });
    assert.equal(node1Keys.keys.length, 1);
    assert.equal(node1Keys.keys[0].node_id, "node-1");

    const sb = Sandbox.fromRecord(client, {
      tenant: "acme",
      sandbox: "sb-att",
      image_ref: "cas:tmpl",
      desired: "Running",
      observed: "Running",
      runtime_generation: 1,
      fence_token: 1,
      assigned_node: "node-1",
      checkpoint: null,
      revision: 2,
      last_activity_unix_ms: 1_000,
      lease: { expires_at_unix_ms: 9_999, hard_deadline_unix_ms: 9_999, renewal_window_ms: 100 },
      policy: {},
    });
    const execRes = await sb.exec(["echo", "ok"]);
    assert.equal(execRes.text(), "ok\n");
    assert.equal(execRes.attestation?.key_id, "ed25519-0123456789abcdef");
    assert.deepEqual(execRes.attestation?.payload.egress_hosts_observed, ["api.github.com"]);
  } finally {
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

test("Issue #312: 1-step live fork() and forkMany(N) via POST /v1/sandboxes/{id}/fork", async () => {
  const mock = await startMockControlServer();
  try {
    await using parent = await Sandbox.create({
      endpoint: mock.endpoint,
      token: "test-token",
      tenant: "acme",
      sandboxId: "sb-ts-live-parent",
    });

    await using solo = await parent.fork({ sandboxId: "sb-ts-live-solo" });
    assert.equal(solo.id, "sb-ts-live-solo");
    assert.equal(solo.record.observed, "Running");

    const fanout = await parent.forkMany(3, { sandboxId: "sb-ts-live-fan" });
    assert.deepEqual(
      fanout.map((c) => c.id),
      ["sb-ts-live-fan-0", "sb-ts-live-fan-1", "sb-ts-live-fan-2"],
    );
    await Promise.all(fanout.map((c) => c.destroy()));

    const restForks = mock.recordedRequests.filter(
      (r) => r.method === "POST" && r.url.startsWith("/v1/sandboxes/sb-ts-live-parent/fork"),
    );
    assert.equal(restForks.length, 2);
    assert.equal(restForks[0]?.body.count, 1);
    assert.equal(restForks[1]?.body.count, 3);
  } finally {
    await mock.close();
  }
});
