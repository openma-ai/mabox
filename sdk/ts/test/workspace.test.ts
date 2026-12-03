import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  DEFAULT_WORKSPACE_HIDE_PATHS,
  MaboxClient,
  WorkspaceProject,
  validateWorkspacePatch,
} from "../src/index.ts";

function hostGit(dir: string, args: string[]): string {
  return execFileSync(
    "git",
    [
      "-c",
      "user.name=Test User",
      "-c",
      "user.email=test@example.com",
      "-c",
      "core.hooksPath=/dev/null",
      "-C",
      dir,
      ...args,
    ],
    { encoding: "utf8" },
  ).trim();
}

function copyTree(src: string, dst: string): void {
  mkdirSync(dst, { recursive: true });
  execFileSync("cp", ["-R", `${src}/.`, dst]);
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const c of req) {
    chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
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
 * In-process mock mabox server that actually executes guest commands inside
 * per-sandbox isolated copies of the shadowed repo directory.
 */
async function startMockWorktreeServer(workRoot: string) {
  const sandboxes = new Map<
    string,
    {
      tenant: string;
      sandbox: string;
      observed: string;
      revision: number;
      repoDir: string;
      tmpDir: string;
      checkpointId: string | null;
      checkpoints: Map<string, string>;
    }
  >();
  let opSeq = 1;
  const ops = new Map<string, { phase: string; error: string | null }>();

  const server = createServer(async (req, res) => {
    const method = req.method ?? "GET";
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const pathname = url.pathname;

    if (method === "GET" && pathname === "/healthz") {
      sendJson(res, 200, { ok: true });
      return;
    }

    if (method === "GET" && pathname === "/v1/state") {
      sendJson(res, 200, {
        nodes: [{ id: "local-1", schedulable: true, capacity_cpu: 4, capacity_memory_mib: 8192 }],
        sandboxes: [...sandboxes.values()].map((s) => ({
          tenant: s.tenant,
          sandbox: s.sandbox,
          observed: s.observed,
          revision: s.revision,
          assigned_node: "local-1",
          checkpoint: s.checkpointId ? { checkpoint_id: s.checkpointId } : null,
        })),
      });
      return;
    }

    if (method === "GET" && pathname === "/v1/nodes") {
      sendJson(res, 200, {
        nodes: [{ id: "local-1", schedulable: true, available_cpu: 4, available_memory_mib: 8192 }],
      });
      return;
    }

    if (method === "GET" && pathname.startsWith("/v1/operation/")) {
      const opId = pathname.slice("/v1/operation/".length);
      const op = ops.get(opId) ?? { phase: "Succeeded", error: null };
      sendJson(res, 200, { operation: { id: opId, ...op } });
      return;
    }

    if (method === "POST" && pathname === "/v1/command") {
      const body = await readJson(req);
      const op = String(body.op ?? "");
      const tenant = String(body.tenant ?? body.child_tenant ?? "default");

      if (op === "get") {
        const sb = sandboxes.get(String(body.sandbox));
        if (!sb) {
          sendJson(res, 404, { error: "not found" });
          return;
        }
        sendJson(res, 200, {
          tenant: sb.tenant,
          sandbox: sb.sandbox,
          observed: sb.observed,
          revision: sb.revision,
          assigned_node: "local-1",
          checkpoint: sb.checkpointId ? { checkpoint_id: sb.checkpointId } : null,
        });
        return;
      }

      if (op === "create") {
        const id = String(body.sandbox);
        const sbRoot = join(workRoot, id);
        const repoDir = join(sbRoot, "repo");
        const tmpDir = join(sbRoot, "tmp");
        mkdirSync(tmpDir, { recursive: true });
        const policy = (body.policy ?? {}) as { mounts?: Array<{ source: string }> };
        if (policy.mounts?.[0]?.source) {
          copyTree(policy.mounts[0].source, repoDir);
        } else {
          mkdirSync(repoDir, { recursive: true });
        }
        const entry = {
          tenant,
          sandbox: id,
          observed: "Creating",
          revision: 1,
          repoDir,
          tmpDir,
          checkpointId: null,
          checkpoints: new Map<string, string>(),
        };
        sandboxes.set(id, entry);
        sendJson(res, 200, {
          operation_id: `op-${opSeq++}`,
          sandbox: { tenant, sandbox: id, observed: "Creating", revision: 1, assigned_node: null },
        });
        return;
      }

      if (op === "assign") {
        const sb = sandboxes.get(String(body.sandbox))!;
        sb.observed = "Running";
        sb.revision += 1;
        const opId = `op-${opSeq++}`;
        ops.set(opId, { phase: "Succeeded", error: null });
        sendJson(res, 200, {
          operation_id: opId,
          sandbox: { tenant: sb.tenant, sandbox: sb.sandbox, observed: "Running", revision: sb.revision, assigned_node: "local-1" },
        });
        return;
      }

      if (op === "pause") {
        const sb = sandboxes.get(String(body.sandbox))!;
        const cpId = String(body.checkpoint_id);
        const cpDir = join(workRoot, "cps", `${sb.sandbox}-${cpId}`);
        copyTree(sb.repoDir, cpDir);
        sb.checkpoints.set(cpId, cpDir);
        sb.checkpointId = cpId;
        sb.observed = "Paused";
        sb.revision += 1;
        const opId = `op-${opSeq++}`;
        ops.set(opId, { phase: "Succeeded", error: null });
        sendJson(res, 200, {
          operation_id: opId,
          sandbox: { tenant: sb.tenant, sandbox: sb.sandbox, observed: "Paused", revision: sb.revision, assigned_node: "local-1" },
        });
        return;
      }

      if (op === "resume" || op === "restore") {
        const sb = sandboxes.get(String(body.sandbox))!;
        if (op === "restore" && body.checkpoint_id) {
          const cpDir = sb.checkpoints.get(String(body.checkpoint_id));
          if (cpDir) {
            rmSync(sb.repoDir, { recursive: true, force: true });
            copyTree(cpDir, sb.repoDir);
          }
        }
        sb.observed = "Running";
        sb.revision += 1;
        const opId = `op-${opSeq++}`;
        ops.set(opId, { phase: "Succeeded", error: null });
        sendJson(res, 200, {
          operation_id: opId,
          sandbox: { tenant: sb.tenant, sandbox: sb.sandbox, observed: "Running", revision: sb.revision, assigned_node: "local-1" },
        });
        return;
      }

      if (op === "fork") {
        const parent = sandboxes.get(String(body.source_sandbox))!;
        const childId = String(body.child_sandbox);
        const cpId = String(body.checkpoint_id ?? parent.checkpointId ?? "");
        const srcDir = parent.checkpoints.get(cpId) ?? parent.repoDir;
        const childRoot = join(workRoot, childId);
        const repoDir = join(childRoot, "repo");
        const tmpDir = join(childRoot, "tmp");
        mkdirSync(tmpDir, { recursive: true });
        copyTree(srcDir, repoDir);
        sandboxes.set(childId, {
          tenant,
          sandbox: childId,
          observed: "Creating",
          revision: 1,
          repoDir,
          tmpDir,
          checkpointId: cpId || null,
          checkpoints: new Map(),
        });
        sendJson(res, 200, {
          operation_id: `op-${opSeq++}`,
          sandbox: { tenant, sandbox: childId, observed: "Creating", revision: 1, assigned_node: null },
        });
        return;
      }

      if (op === "destroy") {
        const sb = sandboxes.get(String(body.sandbox));
        if (sb) {
          sb.observed = "Stopped";
          sb.revision += 1;
        }
        const opId = `op-${opSeq++}`;
        ops.set(opId, { phase: "Succeeded", error: null });
        sendJson(res, 200, {
          operation_id: opId,
          sandbox: { tenant, sandbox: String(body.sandbox), observed: "Stopped", revision: sb?.revision ?? 2 },
        });
        return;
      }
    }

    if (method === "POST" && pathname === "/v1/exec") {
      const body = await readJson(req);
      const sb = sandboxes.get(String(body.sandbox))!;
      const program = String(body.program);
      const args = ((body.args ?? []) as string[]).map((a) =>
        a
          .replaceAll("/tmp/mabox-", `${sb.tmpDir}/mabox-`)
          .replaceAll("/repo/", `${sb.repoDir}/`),
      );
      const env = { ...process.env, ...((body.env ?? {}) as Record<string, string>) };
      let exitCode = 0;
      let stdout = Buffer.alloc(0);
      let stderr = Buffer.alloc(0);
      try {
        stdout = execFileSync(program, args, {
          cwd: sb.repoDir,
          env,
          stdio: ["pipe", "pipe", "pipe"],
          maxBuffer: 32 * 1024 * 1024,
        });
      } catch (err) {
        const e = err as { status?: number; stdout?: Buffer; stderr?: Buffer };
        exitCode = e.status ?? 1;
        stdout = e.stdout ?? Buffer.alloc(0);
        stderr = e.stderr ?? Buffer.alloc(0);
      }
      sendJson(res, 200, {
        operation_id: `exec-${opSeq++}`,
        phase: "Succeeded",
        result: {
          exit_code: exitCode,
          stdout: [...stdout],
          stderr: [...stderr],
        },
      });
      return;
    }

    sendJson(res, 404, { error: `unhandled ${method} ${pathname}` });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    endpoint: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

test("validateWorkspacePatch blocks .git, hidden paths, traversal, and escaping symlinks", () => {
  assert.throws(
    () =>
      validateWorkspacePatch(
        "diff --git a/.GIT/hooks/pre-commit b/.GIT/hooks/pre-commit\n--- /dev/null\n+++ b/.GIT/hooks/pre-commit\n@@ -0,0 +1 @@\n+echo pwn\n",
        DEFAULT_WORKSPACE_HIDE_PATHS,
      ),
    /forbidden Git metadata/,
  );

  assert.throws(
    () =>
      validateWorkspacePatch(
        "diff --git a/.env.production b/.env.production\n--- /dev/null\n+++ b/.env.production\n@@ -0,0 +1 @@\n+KEY=1\n",
        DEFAULT_WORKSPACE_HIDE_PATHS,
      ),
    /hidden\/protected path/,
  );

  assert.throws(
    () =>
      validateWorkspacePatch(
        "diff --git a/src/l b/src/l\nindex 111..222 120000\n--- a/src/l\n+++ b/src/l\n@@ -1 +1 @@\n-ok\n+../../etc/passwd\n",
        DEFAULT_WORKSPACE_HIDE_PATHS,
      ),
    /escapes repo root/,
  );

  const ok = validateWorkspacePatch(
    "diff --git a/src/app.ts b/src/app.ts\nnew file mode 100644\n--- /dev/null\n+++ b/src/app.ts\n@@ -0,0 +1 @@\n+export const x = 1;\n",
    DEFAULT_WORKSPACE_HIDE_PATHS,
  );
  assert.equal(ok.filesChanged, 1);
  assert.deepEqual(ok.added, ["src/app.ts"]);
});

test("WorkspaceProject full lifecycle: fork, step, rollback, merge, dirty-host publish, asTools", async () => {
  const root = mkdtempSync(join(tmpdir(), "mabox-ts-ws-"));
  const repoDir = join(root, "repo");
  mkdirSync(join(repoDir, "src"), { recursive: true });
  hostGit(repoDir, ["init", "-b", "main"]);
  writeFileSync(join(repoDir, "README.md"), "# TS Sample\n");
  writeFileSync(join(repoDir, "src/index.ts"), "export const v = 1;\n");
  hostGit(repoDir, ["add", "."]);
  hostGit(repoDir, ["commit", "-m", "initial"]);

  // Plant hostile hook on host to prove publish never executes host hooks.
  const sentinel = join(root, "hook-ran");
  const hookPath = join(repoDir, ".git/hooks/pre-commit");
  mkdirSync(join(repoDir, ".git/hooks"), { recursive: true });
  writeFileSync(hookPath, `#!/bin/sh\necho bad > "${sentinel}"\nexit 1\n`);
  chmodSync(hookPath, 0o755);

  // Dirty host working tree.
  writeFileSync(join(repoDir, "README.md"), "# User Uncommitted Edit\n");

  const mock = await startMockWorktreeServer(join(root, "vms"));
  try {
    const client = new MaboxClient({ endpoint: mock.endpoint });
    const project = await WorkspaceProject.open(repoDir, {
      client,
      testCmd: "test -f src/a.ts && test -f src/b.ts",
    });

    const wsA = await project.fork("agent-a", { base: "HEAD" });
    const wsB = await project.fork("agent-b", { base: "HEAD" });

    await wsA.exec("printf 'export const a = 1;\\n' > src/a.ts");
    const step1 = await wsA.step("add a", { vmCheckpoint: true });
    assert.ok(step1.vmCheckpointId);

    await wsA.exec("printf 'mistake\\n' > src/bad.ts");
    await wsA.step("mistake");
    await wsA.rollback();
    const badCheck = await wsA.exec("test ! -e src/bad.ts", { rejectOnNonZero: false });
    assert.equal(badCheck.exitCode, 0);

    // Sub-fork from agent-a
    const wsSub = await wsA.fork("agent-a-sub");
    assert.equal(wsSub.parentWorktree, "agent-a");

    await wsB.exec("printf 'export const b = 2;\\n' > src/b.ts");
    const merged = await wsA.mergeFrom(wsB, { verify: true });
    assert.equal(merged.status, "clean");
    assert.equal(merged.verifyExitCode, 0);

    // Publish to host Git branch without touching dirty host working tree or firing hooks.
    const pub = await wsA.publish({ mode: "branch", branch: "feat/ts-combined", verify: true });
    assert.equal(pub.branch?.branch, "feat/ts-combined");
    assert.equal(existsSync(sentinel), false);
    assert.equal(readFileSync(join(repoDir, "README.md"), "utf8"), "# User Uncommitted Edit\n");
    assert.equal(
      hostGit(repoDir, ["show", "feat/ts-combined:src/a.ts"]),
      "export const a = 1;",
    );
    assert.equal(
      hostGit(repoDir, ["show", "feat/ts-combined:src/b.ts"]),
      "export const b = 2;",
    );

    // Agent tools surface (`asTools()`) works end-to-end.
    const tools = project.asTools();
    const diffTool = tools.find((t) => t.name === "worktree_diff");
    assert.ok(diffTool);
    const diffOut = (await diffTool.execute({ name: "agent-a" })) as {
      summary: { filesChanged: number };
    };
    assert.equal(diffOut.summary.filesChanged, 2);

    // Removing dirty worktree refuses unless force: true.
    await assert.rejects(() => wsB.remove(), /unpublished changes/);
    await wsB.remove({ force: true });
    await wsSub.remove({ force: true });
    await wsA.remove({ force: true });
    assert.equal((await project.list()).length, 0);
  } finally {
    await mock.close();
    rmSync(root, { recursive: true, force: true });
  }
});
