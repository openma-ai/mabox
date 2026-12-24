# Official Mabox Python SDK (`mabox`)

Zero-dependency Python 3.9+ SDK (both **sync** and native **`asyncio`**) for
Mabox Firecracker microVM sandboxes, with full parity to `@mabox/sdk`.

## Features

- **Sync & native `asyncio` clients**: `MaboxClient` / `Sandbox` and `AsyncMaboxClient` / `AsyncSandbox` with deterministic `with` / `async with` cleanup.
- **Declarative policies**: `allow_hosts`, `deny_all_network`, `tap_network`, `net_rule`, `Secret.from_ref`, `Mount.{memory,readonly,host_path,shadow}`, and metadata `labels`.
- **Fluent OCI `Template` builder**: `Template.from_image(...).run_cmd(...).copy(...).build(...)` / `.abuild(...)`.
- **Live chunked NDJSON streaming exec & signals**: `proc.lines()`, `proc.stdout()`, `proc.signal("SIGTERM")`, `proc.cancel()`, `proc.kill("SIGKILL")`.
- **Direct binary FS & streaming tar archives**: `sb.fs.read_file`, `write_file`, `stat`, `list_dir`, `upload_archive`, `download_archive` with automatic `/bin/sh` fallback for legacy servers.
- **1-Step Live CoW Forks, Checkpoints & Transactions**: `sb.fork()`, `sb.fork_many(N)` (crash-safe ephemeral checkpoints auto-reclaimed when parent & children stop), `sb.checkpoint()`, `with sb.transaction():` / `async with sb.transaction():`.
- **AI Agent & MCP Tool Helpers**: `sb.as_tools()`, `to_mcp_tools`, `to_openai_tools`, `to_anthropic_tools`.
- **Paginated list & multi-tenant APIs**: `list_sandboxes`, `list_operations`, API keys, quotas, and zero-DB `edge_endpoint` routing.
- **Automatic Linux-primary / macOS-offload Apple Routing**: `AppleRouter` & `AsyncAppleRouter` keep normal agent/CI work on `pool="default"` Linux microVMs and transparently offload direct or nested Apple tool calls (`xcodebuild`, `xcrun`, `simctl`, `codesign`, `notarytool`, `productbuild`, `pod`, etc.) to `pool="macos-arm64"` with workspace tar sync and 2-slot LRU pause/resume lifecycle control.

## Automatic Linux / macOS Apple Routing

```python
from mabox import AppleRouter, AppleRoutingConfig

with AppleRouter.open(
    config=AppleRoutingConfig(
        linux_pool="default",
        macos_pool="macos-arm64",
        macos_lifecycle="pause",  # frees physical Mac 2-VM slot between runs
        workspace_dir="/workspace",
    )
) as router:
    # Runs 100% on Linux (0 macOS sandboxes created)
    router.run("pnpm lint && pnpm test", cwd="/workspace").throw_if_failed()

    # Runs prep on Linux, transparently offloads nested `xcodebuild` / `simctl`
    # to `pool=macos-arm64` with workspace archive sync, and returns artifacts to Linux
    res = router.run(
        "pnpm build && xcodebuild -scheme MyApp build && simctl list devices",
        cwd="/workspace",
    ).throw_if_failed()
    print(res.target, len(res.offloaded_calls))
```

## Quickstart (Sync)

```python
from mabox import Mount, Sandbox, Secret, allow_hosts, to_mcp_tools

with Sandbox.create(
    profile="coding-agent",
    labels={"env": "dev", "team": "agents"},
    network=allow_hosts(["api.github.com", "*.pypi.org"]),
    secrets={"GITHUB_TOKEN": Secret.from_ref("env://GITHUB_TOKEN", ["api.github.com"])},
    mounts={"/workspace": Mount.memory()},
) as sb:
    sb.fs.write_file("/workspace/hello.py", "print('hello from mabox')\n", create_parents=True)
    for line in sb.exec(["python3", "/workspace/hello.py"], stream=True).lines():
        print(line)

    # 1-step live CoW fork directly on a running sandbox (1 -> 1 or 1 -> N);
    # ephemeral fork checkpoints auto-reclaim once parent & children stop.
    branches = sb.fork_many(2)
    try:
        print([b.exec(["python3", "/workspace/hello.py"]).text().strip() for b in branches])
    finally:
        for b in branches:
            b.destroy()

    mcp_schema = to_mcp_tools(sb.as_tools())
```

## Quickstart (`asyncio`)

```python
import asyncio
from mabox import AsyncSandbox, Mount

async def main() -> None:
    async with await AsyncSandbox.create(
        mounts={"/workspace": Mount.memory()},
        labels={"env": "prod"},
    ) as sb:
        res = await sb.exec("uname -a")
        print(res.text())

        async with sb.transaction():
            await sb.fs.write_file("/workspace/data.bin", b"\x00\x01\x02")

asyncio.run(main())
```

## Running Tests

```bash
cd sdk/python
python3 -m unittest discover -s tests -v
```
