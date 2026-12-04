import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join, posix as posixPath, resolve } from "node:path";
import test from "node:test";

import {
  APPLE_TOOLS,
  AppleRouter,
  RoutingMemory,
  buildShimMailboxTar,
  classifyCommand,
  parseShimRequest,
  resolveMacosCommand,
  translateGuestCwd,
  wrapCommandWithAppleShims,
} from "../src/index.ts";

interface SandboxRecord {
  tenant: string;
  sandbox: string;
  pool: string;
  spec: Record<string, unknown>;
  policy: Record<string, unknown>;
  observed: string;
  revision: number;
  assigned_node: string | null;
}

function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolveBody, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => resolveBody(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const raw = Buffer.from(JSON.stringify(body), "utf8");
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": String(raw.length),
  });
  res.end(raw);
}

function buildTarFromDir(dir: string): Buffer {
  const res = spawnSync("tar", ["-cf", "-", "-C", dir, "."], { maxBuffer: 16 * 1024 * 1024 });
  if (res.status !== 0) {
    throw new Error(`tar pack failed: ${res.stderr.toString("utf8")}`);
  }
  return res.stdout;
}

function extractTarToDir(dir: string, tarBytes: Buffer): number {
  const res = spawnSync("tar", ["-xf", "-", "-C", dir], {
    input: tarBytes,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (res.status !== 0) {
    throw new Error(`tar extract failed: ${res.stderr.toString("utf8")}`);
  }
  return 1;
}

test("classifyCommand, resolveMacosCommand, parseShimRequest, and USTAR mailbox tar", () => {
  assert.equal(classifyCommand(["pytest", "-q"]).target, "linux");
  assert.equal(classifyCommand("pnpm build && xcodebuild -scheme App").target, "linux");

  const direct = classifyCommand(["simctl", "list", "devices"]);
  assert.equal(direct.target, "macos");
  assert.deepEqual(direct.directMacosArgv, ["xcrun", "simctl", "list", "devices"]);

  const shellDirect = classifyCommand("CONFIGURATION=Release xcodebuild -version");
  assert.equal(shellDirect.target, "macos");
  assert.deepEqual(shellDirect.directMacosArgv, ["xcodebuild", "-version"]);
  assert.deepEqual(shellDirect.directEnv, { CONFIGURATION: "Release" });

  assert.deepEqual(resolveMacosCommand("/usr/bin/notarytool", ["history"]), [
    "xcrun",
    "notarytool",
    "history",
  ]);
  assert.equal(translateGuestCwd("/workspace/ios", "/workspace", "/mac"), "/mac/ios");
  assert.equal(translateGuestCwd("/", "/workspace", "/mac"), "/mac");

  const req = parseShimRequest(
    Buffer.from("xcodebuild\0/workspace/ios\0-scheme\0My App\0", "utf8"),
    Buffer.from("CONFIGURATION=Release\0PATH=/bad\0", "utf8"),
  );
  assert.equal(req.tool, "xcodebuild");
  assert.equal(req.cwd, "/workspace/ios");
  assert.deepEqual(req.args, ["-scheme", "My App"]);
  assert.deepEqual(req.env, { CONFIGURATION: "Release" });

  const wrapped = wrapCommandWithAppleShims("pnpm build && xcodebuild -version", "/tmp/mb");
  assert.equal(wrapped.command[0], "/bin/sh");
  assert.equal(wrapped.command[1], "-lc");
  assert.ok(wrapped.command[2]?.includes('PATH="$MABOX_APPLE_MAILBOX/bin${PATH:+:$PATH}"'));

  // Verify the generated USTAR tar unpacks cleanly with real `tar`.
  const tarBytes = buildShimMailboxTar(APPLE_TOOLS);
  const listed = spawnSync("tar", ["-tf", "-"], { input: tarBytes });
  assert.equal(listed.status, 0, listed.stderr.toString("utf8"));
  const entries = listed.stdout.toString("utf8").split("\n").filter(Boolean);
  assert.ok(entries.includes("bin/xcodebuild"));
  assert.ok(entries.includes("bin/simctl"));
});

test("AppleRouter routes Linux-only locally, offloads nested Apple calls, and pauses Mac slot", async () => {
  if (process.platform === "win32") {
    return;
  }

  const root = await mkdtemp(join(tmpdir(), "mabox-ts-apple-"));
  const macosBin = join(root, "fake-macos-bin");
  const sandboxesRoot = join(root, "sandboxes");
  await mkdir(macosBin, { recursive: true });
  await mkdir(sandboxesRoot, { recursive: true });

  const fakeXcodebuild = join(macosBin, "xcodebuild");
  await writeFile(
    fakeXcodebuild,
    "#!/bin/sh\n" +
      "set -eu\n" +
      "mkdir -p build\n" +
      'in_val=$(cat input.txt 2>/dev/null || echo none)\n' +
      'printf \'ts-mac-artifact:%s:%s:%s\\n\' "$in_val" "${CONFIGURATION:-unset}" "$*" > build/result.txt\n' +
      'printf \'MACOS_XCODEBUILD cfg=%s args=%s\\n\' "${CONFIGURATION:-unset}" "$*"\n',
    "utf8",
  );
  await chmod(fakeXcodebuild, 0o755);

  const fakeXcrun = join(macosBin, "xcrun");
  await writeFile(fakeXcrun, "#!/bin/sh\nprintf 'MACOS_XCRUN:%s\\n' \"$*\"\n", "utf8");
  await chmod(fakeXcrun, 0o755);

  const sandboxes = new Map<string, SandboxRecord>();
  const sandboxDirs = new Map<string, string>();
  const operations = new Map<string, Record<string, unknown>>();
  const createdByPool = new Map<string, string[]>();
  const lifecycleEvents: Array<[string, string]> = [];
  let opSeq = 1;

  const resolveGuestPath = (sbId: string, guestPath: string): string => {
    const norm = posixPath.normalize(guestPath);
    const sbRoot = resolve(sandboxDirs.get(sbId)!);
    const rel = norm.replace(/^\/+/, "");
    const target = rel ? resolve(sbRoot, rel) : sbRoot;
    if (target !== sbRoot && !target.startsWith(`${sbRoot}/`)) {
      throw new Error(`path escapes sandbox root: ${guestPath}`);
    }
    return target;
  };

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      const path = url.pathname;
      const body = await readBody(req);

      if (req.method === "GET" && path === "/v1/nodes") {
        sendJson(res, 200, {
          nodes: [
            {
              id: "node-linux-1",
              pool: "default",
              schedulable: true,
              available_cpu: 32,
              available_memory_mib: 65536,
            },
            {
              id: "node-macos-1",
              pool: "macos-arm64",
              schedulable: true,
              available_cpu: 12,
              available_memory_mib: 16384,
            },
          ],
        });
        return;
      }

      if (req.method === "GET" && path.startsWith("/v1/operation/")) {
        const opId = decodeURIComponent(path.slice("/v1/operation/".length));
        const op = operations.get(opId);
        if (!op) {
          sendJson(res, 404, { error: `unknown op ${opId}` });
          return;
        }
        sendJson(res, 200, { operation: op });
        return;
      }

      if (path.startsWith("/v1/sandboxes/")) {
        const rest = path.slice("/v1/sandboxes/".length);
        const slash = rest.indexOf("/");
        const sbId = decodeURIComponent(rest.slice(0, slash));
        const tail = rest.slice(slash + 1);
        const guestPath = url.searchParams.get("path") ?? "/";
        const hostPath = resolveGuestPath(sbId, guestPath);

        if (req.method === "GET" && tail === "fs") {
          try {
            const data = await readFile(hostPath);
            res.writeHead(200, {
              "content-type": "application/octet-stream",
              "content-length": String(data.length),
            });
            res.end(data);
          } catch {
            sendJson(res, 404, { error: `No such file: ${guestPath}` });
          }
          return;
        }

        if (req.method === "PUT" && tail === "fs") {
          if (url.searchParams.get("create_parents") === "true") {
            await mkdir(join(hostPath, ".."), { recursive: true });
          }
          await writeFile(hostPath, body);
          sendJson(res, 200, { bytes: body.length });
          return;
        }

        if (req.method === "GET" && tail === "fs/stat") {
          try {
            const st = await stat(hostPath);
            sendJson(res, 200, {
              exists: true,
              is_dir: st.isDirectory(),
              is_file: st.isFile(),
              size_bytes: st.isFile() ? st.size : 0,
              mode: st.mode & 0o777,
            });
          } catch {
            sendJson(res, 200, {
              exists: false,
              is_dir: false,
              is_file: false,
              size_bytes: 0,
              mode: 0,
            });
          }
          return;
        }

        if (req.method === "GET" && tail === "fs/list") {
          try {
            const names = await readdir(hostPath);
            const entries = [];
            for (const name of names) {
              const st = await stat(join(hostPath, name));
              entries.push({
                name,
                is_dir: st.isDirectory(),
                is_file: st.isFile(),
                size_bytes: st.isFile() ? st.size : 0,
                mode: st.mode & 0o777,
              });
            }
            sendJson(res, 200, { entries });
          } catch {
            sendJson(res, 404, { error: `No such directory: ${guestPath}` });
          }
          return;
        }

        if (req.method === "GET" && tail === "archive") {
          const tarData = buildTarFromDir(hostPath);
          res.writeHead(200, {
            "content-type": "application/x-tar",
            "content-length": String(tarData.length),
          });
          res.end(tarData);
          return;
        }

        if (req.method === "PUT" && tail === "archive") {
          await mkdir(hostPath, { recursive: true });
          const entries = extractTarToDir(hostPath, body);
          sendJson(res, 200, { total_bytes: body.length, entries });
          return;
        }
      }

      if (req.method === "POST" && path === "/v1/command") {
        const cmd = JSON.parse(body.toString("utf8")) as Record<string, unknown>;
        const op = String(cmd.op);
        const sbId = String(cmd.sandbox);
        if (op === "create") {
          const pool = String(cmd.pool ?? "default");
          const sbDir = join(sandboxesRoot, sbId);
          await mkdir(join(sbDir, "tmp"), { recursive: true });
          await mkdir(join(sbDir, "var", "tmp"), { recursive: true });
          const rec: SandboxRecord = {
            tenant: String(cmd.tenant ?? "default"),
            sandbox: sbId,
            pool,
            spec: (cmd.spec as Record<string, unknown>) ?? {},
            policy: (cmd.policy as Record<string, unknown>) ?? {},
            observed: "Created",
            revision: 1,
            assigned_node: null,
          };
          sandboxes.set(sbId, rec);
          sandboxDirs.set(sbId, sbDir);
          createdByPool.set(pool, [...(createdByPool.get(pool) ?? []), sbId]);
          lifecycleEvents.push([sbId, `create:${pool}`]);
          sendJson(res, 200, { sandbox: rec });
          return;
        }
        if (op === "get") {
          sendJson(res, 200, sandboxes.get(sbId));
          return;
        }
        const rec = sandboxes.get(sbId)!;
        const opId = `op-${opSeq++}`;
        if (op === "assign") {
          rec.observed = "Running";
          rec.revision += 1;
          rec.assigned_node = rec.pool === "macos-arm64" ? "node-macos-1" : "node-linux-1";
          lifecycleEvents.push([sbId, "assign"]);
        } else if (op === "pause") {
          rec.observed = "Paused";
          rec.revision += 1;
          lifecycleEvents.push([sbId, "pause"]);
        } else if (op === "resume") {
          rec.observed = "Running";
          rec.revision += 1;
          lifecycleEvents.push([sbId, "resume"]);
        } else if (op === "destroy") {
          rec.observed = "Stopped";
          rec.revision += 1;
          lifecycleEvents.push([sbId, "destroy"]);
        }
        operations.set(opId, { operation_id: opId, phase: "Succeeded" });
        sendJson(res, 200, { operation_id: opId, sandbox: rec });
        return;
      }

      if (req.method === "POST" && path === "/v1/exec") {
        const payload = JSON.parse(body.toString("utf8")) as {
          sandbox: string;
          program: string;
          args?: string[];
          cwd?: string;
          env?: Record<string, string>;
        };
        const rec = sandboxes.get(payload.sandbox)!;
        const hostCwd = resolveGuestPath(payload.sandbox, payload.cwd ?? "/");
        await mkdir(hostCwd, { recursive: true });

        const procEnv: NodeJS.ProcessEnv = { ...process.env };
        for (const [k, v] of Object.entries(payload.env ?? {})) {
          if ((k === "MABOX_APPLE_MAILBOX" || k === "MABOX_APPLE_MAILBOX_INIT") && v.startsWith("/")) {
            procEnv[k] = resolveGuestPath(payload.sandbox, v);
          } else {
            procEnv[k] = v;
          }
        }
        if (rec.pool === "macos-arm64") {
          procEnv.PATH = `${macosBin}:${procEnv.PATH ?? ""}`;
        }

        const args = [...(payload.args ?? [])];
        if ((payload.program === "/bin/rm" || payload.program === "/bin/mkdir") && args.length > 0) {
          const last = args[args.length - 1]!;
          if (last.startsWith("/")) {
            args[args.length - 1] = resolveGuestPath(payload.sandbox, last);
          }
        }

        const completed = await new Promise<{ status: number; stdout: Buffer; stderr: Buffer }>(
          (resolveProc, rejectProc) => {
            const child = spawn(payload.program, args, {
              cwd: hostCwd,
              env: procEnv,
              stdio: ["ignore", "pipe", "pipe"],
            });
            const outChunks: Buffer[] = [];
            const errChunks: Buffer[] = [];
            child.stdout.on("data", (d: Buffer) => outChunks.push(d));
            child.stderr.on("data", (d: Buffer) => errChunks.push(d));
            const timer = setTimeout(() => {
              child.kill("SIGKILL");
            }, 15_000);
            child.on("error", (e) => {
              clearTimeout(timer);
              rejectProc(e);
            });
            child.on("close", (code) => {
              clearTimeout(timer);
              resolveProc({
                status: code ?? 1,
                stdout: Buffer.concat(outChunks),
                stderr: Buffer.concat(errChunks),
              });
            });
          },
        );
        const opId = `op-${opSeq++}`;
        const resultObj = {
          exit_code: completed.status,
          stdout: Array.from(completed.stdout),
          stderr: Array.from(completed.stderr),
        };
        operations.set(opId, { operation_id: opId, phase: "Succeeded", result: resultObj });
        sendJson(res, 200, { operation_id: opId, phase: "Succeeded", result: resultObj });
        return;
      }

      sendJson(res, 404, { error: `unhandled ${req.method} ${path}` });
    } catch (err) {
      sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
    }
  });

  await new Promise<void>((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  const address = server.address();
  assert.ok(address && typeof address === "object");
  const endpoint = `http://127.0.0.1:${address.port}`;

  try {
    const memory = new RoutingMemory();
    {
      await using router = await AppleRouter.open({
        endpoint,
        memory,
        routing: {
          workspaceDir: "/workspace",
          macosWorkspaceDir: "/workspace",
          macosLifecycle: "pause",
          pollIntervalMs: 20,
        },
      });

      // 1. Linux-only work creates zero macOS sandboxes.
      const r1 = await router.run("printf 'from-ts-linux' > input.txt && echo ts-linux-ok", {
        cwd: "/workspace",
      });
      assert.equal(r1.ok, true);
      assert.equal(r1.target, "linux");
      assert.equal(r1.text().trim(), "ts-linux-ok");
      assert.equal((createdByPool.get("macos-arm64") ?? []).length, 0);

      // 2. Hybrid script invokes nested `xcodebuild` + `simctl` and reads macOS artifact back on Linux.
      const r2 = await router.run(
        "echo pre && CONFIGURATION=Release xcodebuild -scheme TsApp && simctl list && cat build/result.txt",
        { cwd: "/workspace" },
      );
      assert.equal(r2.ok, true, r2.stderrText());
      assert.equal(r2.target, "hybrid");
      assert.equal(r2.offloadedCalls.length, 2);
      assert.deepEqual(r2.offloadedCalls[1]?.resolvedCommand, ["xcrun", "simctl", "list"]);
      assert.ok(r2.text().includes("ts-mac-artifact:from-ts-linux:Release:-scheme TsApp"));
      assert.ok(r2.text().includes("MACOS_XCRUN:simctl list"));

      const macIds = createdByPool.get("macos-arm64") ?? [];
      assert.equal(macIds.length, 1);
      const macId = macIds[0]!;
      assert.equal(sandboxes.get(macId)?.observed, "Paused");

      // 3. Direct Apple fast-path resumes paused macOS sandbox.
      const r3 = await router.run(["simctl", "boot", "iPhone-16"], { cwd: "/workspace" });
      assert.equal(r3.ok, true);
      assert.equal(r3.target, "macos");
      assert.equal(r3.text().trim(), "MACOS_XCRUN:simctl boot iPhone-16");
      assert.deepEqual(
        lifecycleEvents.filter(([id]) => id === macId).map(([, ev]) => ev),
        ["create:macos-arm64", "assign", "pause", "resume", "pause"],
      );
    }

    const macId = (createdByPool.get("macos-arm64") ?? [])[0]!;
    assert.equal(sandboxes.get(macId)?.observed, "Stopped");
    assert.equal(memory.summary().totalRuns, 3);
    assert.equal(memory.summary().linuxOnlyRuns, 1);
    assert.equal(memory.summary().appleRuns, 2);

    // Verify RoutingMemory save/load round-trip.
    const memPath = join(root, "memory.json");
    await memory.save(memPath);
    const loaded = await RoutingMemory.load(memPath);
    assert.equal(loaded.summary().totalRuns, 3);
  } finally {
    server.close();
    await rm(root, { recursive: true, force: true });
  }
});
