import assert from "node:assert/strict";
import http from "node:http";
import test from "node:test";
import { MaboxClient, buildPolicyWire } from "../src/index.ts";

test("buildPolicyWire encodes ADR-014 isolation, sub-core CPU, GPU, and Dormant fields", () => {
  const wire = buildPolicyWire({
    pool: "gpu-l4",
    isolation: {
      min_class: "user_kernel",
      max_class: "micro_vm",
      upgrade_policy: "auto_upgrade",
      required_capabilities: ["invoke_http", "gpu_nvidia", "sub_core_cpu"],
    },
    cpuMillicores: 250,
    gpuCount: 1,
    lazyCompute: true,
    dormantIdleMs: 120_000,
  });

  assert.equal(wire.pool, "gpu-l4");
  assert.deepEqual(wire.isolation, {
    min_class: "user_kernel",
    max_class: "micro_vm",
    upgrade_policy: "auto_upgrade",
    required_capabilities: ["invoke_http", "gpu_nvidia", "sub_core_cpu"],
  });
  assert.equal(wire.cpu_millicores, 250);
  assert.equal(wire.gpu_count, 1);
  assert.equal(wire.lazy_compute, true);
  assert.equal(wire.dormant_idle_ms, 120_000);
});

test("MaboxClient.services covers deploy, list, get, revisions, traffic, replicas, demand, route, and delete", async () => {
  const recorded: Array<{ method: string; url: string; body: unknown }> = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const body = raw.length > 0 ? JSON.parse(raw) : undefined;
      recorded.push({ method: req.method ?? "", url: req.url ?? "", body });
      res.setHeader("content-type", "application/json");
      if (req.method === "POST" && req.url === "/v1/services") {
        res.end(
          JSON.stringify({
            service: {
              tenant: "acme",
              service_id: "api",
              domains: ["api.acme.apps.mabox.dev"],
              traffic: [{ revision_id: "rev-1", weight: 100 }],
              route_version: 1,
              created_unix_ms: 1,
              updated_unix_ms: 1,
            },
            revision: {
              tenant: "acme",
              service_id: "api",
              revision_id: "rev-1",
              template_id: "node22",
              port: 8080,
              spec: { image_ref: "template://node22", vcpu_count: 1, memory_mib: 512 },
              status: "active",
              created_unix_ms: 1,
            },
          }),
        );
        return;
      }
      if (req.method === "GET" && req.url === "/v1/services?tenant=acme") {
        res.end(JSON.stringify({ services: [{ tenant: "acme", service_id: "api", route_version: 1, created_unix_ms: 1, updated_unix_ms: 1 }] }));
        return;
      }
      if (req.method === "GET" && req.url === "/v1/services/api?tenant=acme") {
        res.end(JSON.stringify({ service: { tenant: "acme", service_id: "api", route_version: 2, created_unix_ms: 1, updated_unix_ms: 2 }, revisions: [], replicas: [] }));
        return;
      }
      if (req.method === "POST" && req.url === "/v1/services/api/traffic") {
        res.end(JSON.stringify({ tenant: "acme", service_id: "api", traffic: [{ revision_id: "rev-1", weight: 80 }, { revision_id: "rev-2", weight: 20 }], route_version: 3, created_unix_ms: 1, updated_unix_ms: 3 }));
        return;
      }
      if (req.method === "GET" && req.url === "/v1/services/api/replicas?tenant=acme") {
        res.end(JSON.stringify({ replicas: [{ tenant: "acme", service_id: "api", revision_id: "rev-1", sandbox_id: "sb-1", isolation_class: "user_kernel", health_state: "ready", created_unix_ms: 1, last_active_unix_ms: 2 }] }));
        return;
      }
      if (req.method === "POST" && req.url === "/v1/services/api/scale-demand") {
        res.end(JSON.stringify({ revision_id: "rev-1", active_edges: 1, total_inflight: 4, total_queued: 2, total_demand: 6, raw_desired_replicas: 2, stabilized_desired_replicas: 2, current_ready_replicas: 1, current_active_replicas: 1, scale_up_delta: 1, drain_delta: 0 }));
        return;
      }
      if (req.method === "GET" && req.url === "/v1/ingress/service-route?host=api.acme.apps.mabox.dev") {
        res.end(JSON.stringify({ tenant: "acme", service_id: "api", pool: "default", host: "api.acme.apps.mabox.dev", route_version: 3, auth_mode: "public", traffic: [{ revision_id: "rev-1", weight: 100 }], revisions: [] }));
        return;
      }
      if (req.method === "DELETE" && req.url === "/v1/services/api?tenant=acme") {
        res.end(JSON.stringify({ tenant: "acme", service_id: "api", route_version: 3, created_unix_ms: 1, updated_unix_ms: 4 }));
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: "not found" }));
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert(addr && typeof addr === "object");

  try {
    const client = new MaboxClient({
      endpoint: `http://127.0.0.1:${addr.port}`,
      tenant: "acme",
    });

    const deployed = await client.services.deploy({
      serviceId: "api",
      domains: ["api.acme.apps.mabox.dev"],
      defaultIsolation: { min_class: "user_kernel" },
      revision: {
        revisionId: "rev-1",
        templateId: "node22",
        port: 8080,
        scaling: { min_replicas: 0, max_replicas: 10, target_concurrency: 4 },
      },
    });
    assert.equal(deployed.service.service_id, "api");
    assert.equal(deployed.revision?.revision_id, "rev-1");

    const listed = await client.services.list();
    assert.equal(listed.length, 1);

    const detail = await client.services.get("api");
    assert.equal(detail.service.route_version, 2);

    const shifted = await client.services.setTraffic("api", [
      { revision_id: "rev-1", weight: 80 },
      { revision_id: "rev-2", weight: 20 },
    ]);
    assert.equal(shifted.route_version, 3);

    const replicas = await client.services.replicas("api");
    assert.equal(replicas[0]?.sandbox_id, "sb-1");

    const decision = await client.services.reportScaleDemand("api", {
      edge_id: "edge-1",
      revision_id: "rev-1",
      inflight: 4,
      queued: 2,
    });
    assert.equal(decision.scale_up_delta, 1);

    const route = await client.services.resolveRoute("api.acme.apps.mabox.dev");
    assert.equal(route.service_id, "api");

    const deleted = await client.services.delete("api");
    assert.equal(deleted.service_id, "api");
    assert.equal(recorded.length, 8);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("MaboxClient.promoteSandbox covers isolate distill canary and same-tier service mode", async () => {
  const recorded: Array<{ method: string; url: string; body: Record<string, unknown> }> = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const body = raw.length > 0 ? (JSON.parse(raw) as Record<string, unknown>) : {};
      recorded.push({ method: req.method ?? "", url: req.url ?? "", body });
      res.setHeader("content-type", "application/json");
      if (req.method === "POST" && req.url === "/v1/sandboxes/sb-preview-1/promote") {
        res.end(
          JSON.stringify({
            mode: body.mode ?? "isolate",
            tenant: body.tenant ?? "acme",
            sandbox_id: "sb-preview-1",
            template_id: `promote-${String(body.service_id)}-rev-2`,
            service: {
              tenant: "acme",
              service_id: body.service_id,
              domains: ["shop.acme.apps.mabox.dev"],
              traffic: [
                { revision_id: "rev-1", weight: 85 },
                { revision_id: "rev-2", weight: 15 },
              ],
              route_version: 2,
              created_unix_ms: 1,
              updated_unix_ms: 2,
            },
            revision: {
              tenant: "acme",
              service_id: body.service_id,
              revision_id: "rev-2",
              template_id: `promote-${String(body.service_id)}-rev-2`,
              port: Number(body.port ?? 8080),
              spec: { image_ref: "cas://" + "a".repeat(64), vcpu_count: 1, memory_mib: 128 },
              status: "active",
              created_unix_ms: 2,
            },
            distill:
              body.mode === "service"
                ? null
                : {
                    manifest: {
                      version: 1,
                      runtime: "workerd",
                      bundle_root: "dist/server",
                      entry: "index.js",
                    },
                    bundle_cas_digest: "a".repeat(64),
                    bundle_bytes: 4096,
                    bundle_file_count: 2,
                    bundle_is_tar: true,
                    assets_bytes: 0,
                    assets_file_count: 0,
                    stripped_os_files: 0,
                    smoke_check: {
                      mode: "live_runtime_probe",
                      passed: true,
                      http_status: 200,
                      duration_ms: 25,
                      detail: "ok",
                    },
                  },
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: "not found" }));
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert(addr && typeof addr === "object");

  try {
    const client = new MaboxClient({
      endpoint: `http://127.0.0.1:${addr.port}`,
      tenant: "acme",
    });

    const isolateRes = await client.promoteSandbox("sb-preview-1", {
      serviceId: "shop",
      mode: "isolate",
      canaryPercent: 15,
      manifestPath: ".mabox/output/manifest.json",
      minIsolation: "micro_vm",
      requireLiveSmoke: true,
    });
    assert.equal(isolateRes.mode, "isolate");
    assert.equal(isolateRes.service.route_version, 2);
    assert.equal(isolateRes.distill?.bundle_cas_digest, "a".repeat(64));
    assert.equal(recorded[0]?.body.canary_percent, 15);
    assert.equal(recorded[0]?.body.min_isolation, "micro_vm");
    assert.equal(recorded[0]?.body.require_live_smoke, true);

    const svcRes = await client.services.promoteSandbox("sb-preview-1", {
      serviceId: "ml-api",
      mode: "service",
      checkpointId: "cp-prod-1",
      port: 9000,
      scaling: { min_replicas: 0, max_replicas: 8 },
    });
    assert.equal(svcRes.mode, "service");
    assert.equal(recorded[1]?.body.checkpoint_id, "cp-prod-1");
    assert.equal(recorded[1]?.body.port, 9000);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
