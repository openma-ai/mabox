# `@mabox/sdk`

Zero-dependency TypeScript SDK for **mabox** Firecracker microVMs — combining Gondolin-inspired composable security/filesystem ergonomics with mabox's sub-millisecond `userfaultfd` restore, packed incremental checkpoints, and copy-on-write `fork()`.

## Quickstart

Start a local cloud-parity dev server on macOS, Windows, or Linux with
`mabox dev` (defaults to `http://127.0.0.1:8080`), or set `MABOX_ENDPOINT` and
`MABOX_CONTROL_API_TOKEN` for a cloud cluster:

```ts
import { Sandbox, Mount, Secret, allowHosts } from "@mabox/sdk";

await using sb = await Sandbox.create({
  // Defaults to process.env.MABOX_ENDPOINT ?? "http://127.0.0.1:8080"
  profile: "coding-agent",
  network: allowHosts(["api.github.com", "pypi.org"]),
  secrets: {
    // Guest sees only a safe placeholder; real token is injected by host vsock proxy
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

// 1) Thenable ExecProcess: await directly OR stream lines live
const proc = sb.exec(["pytest", "-q"], { cwd: "/workspace", timeoutMs: 30_000 });
for await (const line of proc.lines()) {
  console.log(line);
}
const result = await proc;

// 2) Native binary/text filesystem helpers
await sb.fs.writeFile("/workspace/hello.txt", "hello mabox\n", { createParents: true });
const content = await sb.fs.readText("/workspace/hello.txt");

// 3) Sub-100ms incremental checkpoint + parallel CoW fork
const cp = await sb.checkpoint();
const [branchA, branchB] = await Promise.all([cp.fork(), cp.fork()]);
try {
  await Promise.all([branchA.exec("npm test"), branchB.exec("npm run lint")]);
} finally {
  await Promise.all([branchA.destroy(), branchB.destroy()]);
}

// 4) Export standard Agent/MCP tools in one call
const tools = sb.asTools();
```

## Running Tests

Requires Node.js >= 22.6 (Node 24 runs TypeScript natively with zero install):

```bash
cd sdk/ts && npm test
```
