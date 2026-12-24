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

// 3) 1-step live CoW fork directly on a running sandbox (1 -> 1 or 1 -> N);
//    ephemeral fork checkpoints auto-reclaim when parent & children stop.
const [branchA, branchB] = await sb.forkMany(2);
try {
  await Promise.all([branchA.exec("npm test"), branchB.exec("npm run lint")]);
} finally {
  await Promise.all([branchA.destroy(), branchB.destroy()]);
}

// 4) Export standard Agent/MCP tools in one call
const tools = sb.asTools();
```

## Automatic Linux / macOS Apple Routing

```ts
import { AppleRouter } from "@mabox/sdk";

await using router = await AppleRouter.open({
  routing: {
    linuxPool: "default",
    macosPool: "macos-arm64",
    macosLifecycle: "pause", // frees physical Mac 2-VM slot between runs
    workspaceDir: "/workspace",
  },
});

// Pure Linux work creates zero macOS sandboxes
await router.run("pnpm lint && pnpm test", { cwd: "/workspace" });

// Nested Apple tools (`xcodebuild`, `xcrun`, `simctl`, `codesign`, `pod`, ...)
// automatically sync `/workspace` to `pool=macos-arm64`, execute on macOS,
// sync build artifacts back, and relay stdout/stderr/exit code to Linux
const res = await router.run(
  "pnpm build && xcodebuild -scheme MyApp build && simctl list devices",
  { cwd: "/workspace" },
);
console.log(res.target, res.offloadedCalls.length);
```

## Running Tests

Requires Node.js >= 22.6 (Node 24 runs TypeScript natively with zero install):

```bash
cd sdk/ts && npm test
```
