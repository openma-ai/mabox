# Local Development Guide (macOS, Windows & Linux)

`mabox` runs the **exact same HTTP API and core control/node state machine**
locally and in the cloud (see [ADR-010](adr/ADR-010-local-dev-parity.md)).
Switching between your laptop and a production cluster only changes
`MABOX_ENDPOINT` and `MABOX_CONTROL_API_TOKEN`.

## Platform Support Matrix

| Host OS | Recommended Local Runtime | Isolation & Snapshot Mechanism | Requirements |
| :--- | :--- | :--- | :--- |
| **Linux (with KVM)** | `firecracker` | Hardware KVM microVM + Virtio-VSOCK + UFFD lazy memory + `FICLONE` CoW | `/dev/kvm`, `MABOX_FIRECRACKER_BIN`, `MABOX_KERNEL_IMAGE` |
| **macOS (Apple Silicon / Intel)** | `apple-vz` | Apple `Virtualization.framework` Linux microVM + Virtio-VSOCK (exact same `mabox-guest-agent` & `mabox-proxy`) + APFS `clonefile` CoW + macOS 14+ ARM64 hardware state save/restore | `mabox init` (builds `~/.mabox/artifacts/{vmlinux,initramfs.img,rootfs.ext4}`); zero Docker needed at runtime |
| **Linux (without KVM)** | `linux-ns` | Daemonless Linux `user`/`mount`/`pid`/`ipc`/`uts`/`net` namespaces + LocalFS CoW reflinks + `mabox-proxy` | `unshare`/`nsenter` + `mabox init` (`~/.mabox/artifacts/rootfs`) |
| **Windows** | `wsl` | Native Windows Hyper-V / WSL2 Linux microVM + persistent socket exec agent + `cp --reflink=auto` CoW + `mabox-proxy` | `wsl --install` (WSL2); Win11 nested `/dev/kvm` can also run Firecracker inside WSL2 |
| **Fallback (Any OS)** | `container` | Docker / Podman container runtime (`--runtime container`) | Running Docker or Podman daemon |

> Production cloud profiles (`MABOX_PROFILE=cloud` or `MABOX_CLOUD_ONLY=true`)
> remain strictly fail-closed on Firecracker + `/dev/kvm` and reject all local
> non-Firecracker backends.

## 1. Check Host Readiness & Initialize Native Artifacts

```bash
cargo run -p mabox-cli --bin mabox -- doctor
cargo run -p mabox-cli --bin mabox -- init
```

`mabox init` builds the local Linux kernel (`vmlinux`), fast-boot `initramfs.img`,
and genuine ext4/directory rootfs with static `mabox-guest-agent` under
`~/.mabox/artifacts` with **100% zero Docker / zero Podman**:
- **Prebuilt release download (`--url <tarball>` / `MABOX_ARTIFACTS_URL`)**:
  downloads and SHA-256 verifies a prebuilt release tarball natively in Rust
  (works on macOS, Linux, and Windows with zero toolchain dependencies).
- **Native zero-Docker self-bootstrap build (default / `--from-source`)**:
  cross-compiles static musl `mabox-guest-agent` natively via `rust-lld`,
  fetches Alpine packages directly over HTTPS into `~/.mabox/cache/alpine/`,
  extracts `vmlinux` + `initramfs.img`, and populates a genuine case-sensitive
  Linux `rootfs.ext4` via an ephemeral ~4s native Apple `Virtualization.framework`
  microVM on macOS (or native `apk.static` + `mke2fs` on Linux).
Use `mabox doctor --json` for machine-readable diagnostics.

## 2. Start the Local Dev Server

```bash
cargo run -p mabox-cli --bin mabox -- dev
```

`mabox dev` starts a single process on `http://127.0.0.1:8080` combining:
- The exact same lock-free `tokio` + `hyper` HTTP control server as
  `mabox-control-server`, depending only on the inverted `ControlRepository`
  trait. Local dev defaults to high-performance embedded SQLite
  (`~/.mabox/state/control.db` with WAL, 256 MiB mmap, single-writer group
  commit, and wait-free `papaya` read tables; switchable to `--store lsm` for
  `fjall` LSM), paired with LocalFS CoW artifact storage (`LayerStore::open_local_fs`
  + `clone_file_cow`).
- The unified consistent-hash sharded parallel `ShardedNodeWorker` engine
  (64 shards, default concurrency `clamp(2 * cores, 16..32)`), shared verbatim
  with cloud `mabox-node-agent`. Local `mabox dev` plugs in a zero-JSON typed
  in-process `DirectControlTransport` directly onto `ControlServer`, while
  cloud workers plug in a pooled keep-alive `HttpControlTransport` (`/v1/node/poll`,
  `/v1/event`, `/v1/exec/event`). Both use lock-free `ConcurrentExecHandle`
  (`Firecracker` & `AppleVz`) over persistent keep-alive Virtio-VSOCK
  connection pools so parallel commands against the same sandbox never serialize.
- High-density local overcommit (`--cpu-overcommit 8.0`, `--memory-overcommit 4.0`)
  guarded by live physical RAM telemetry (`vm_stat` on macOS, `/proc/meminfo`
  on Linux), automatic `virtio-balloon` reclaim (`--balloon-pct 75`), and hard
  OOM-guard soft-cordon (`--max-host-mem-pct 90`).
- Cloud `ProfileCatalog` workload trimming parity (per-profile `kernel_ref`,
  automatic initramfs skip for trimmed kernels, `rootfs_ref`, `boot_args`,
  `golden_snapshot`, `evict_on_pause`, and `balloon_mib`), Rust PID 1 guest init
  (`mabox-guest-agent`, zero shell forks), automatic golden hardware snapshot
  pre-warming, `evict_on_pause` (zero host RAM / zero processes while paused),
  zero-copy `VirtioFS + overlayfs` shadow mounts (with automatic `cp -a`
  fallback and APFS CoW preservation across pause/fork), CPU-architecture
  checkpoint guardrails, and optional Rosetta 2 (`MABOX_VZ_ROSETTA=1`) on
  macOS Apple `Virtualization.framework`.
- Automatic native backend selection (`--runtime auto|firecracker|apple-vz|linux-ns|wsl|container|in-memory`):
  `firecracker` (Linux KVM) -> `apple-vz` (macOS) -> `linux-ns` (Linux non-KVM)
  -> `wsl` (Windows Hyper-V/WSL2) -> `container` fallback.

## 3. Use the `mabox` CLI (Local or Cloud)

```bash
# Run a one-off ephemeral sandbox (auto-destroyed on exit)
mabox run -- echo "hello from mabox"

# Create a persistent sandbox with a shadow repo mount that hides .env,
# egress allowlist, and host-injected placeholder secret
mabox create \
  --id dev-agent \
  --shadow "$PWD:/repo" --hide .env --hide .git/hooks \
  --allow-host api.github.com \
  --secret GITHUB_TOKEN=env://GITHUB_TOKEN@api.github.com

# Inspect, execute, copy files, attach a native interactive PTY shell, or
# forward local TCP ports into the air-gapped microVM over Virtio-VSOCK
mabox ps
mabox exec dev-agent --cwd /repo -- ls -la
mabox cp ./notes.txt dev-agent:/tmp/notes.txt
mabox shell dev-agent --cwd /repo
mabox port-forward dev-agent 8080:3000

# Pause -> Checkpoint -> Fork -> Rollback -> Snapshot GC -> Destroy
mabox pause dev-agent --checkpoint cp-1
mabox resume dev-agent
mabox pause dev-agent --checkpoint cp-2
mabox snapshot ls dev-agent
mabox fork dev-agent --checkpoint cp-1 --id dev-agent-branch
mabox restore dev-agent --checkpoint cp-1
mabox snapshot rm dev-agent cp-2
mabox rm dev-agent-branch
mabox rm dev-agent
```

To point the exact same commands at a cloud deployment:

```bash
export MABOX_ENDPOINT=https://mabox-control.example.com
export MABOX_CONTROL_API_TOKEN=...
mabox ps
```

## 4. Use `@mabox/sdk` with Zero Local Config

With `mabox dev` running on `http://127.0.0.1:8080`, `@mabox/sdk` defaults to
`MABOX_ENDPOINT` or `http://127.0.0.1:8080`:

```ts
import { Sandbox, Mount, Secret, allowHosts } from "@mabox/sdk";

await using sb = await Sandbox.create({
  network: allowHosts(["api.github.com"]),
  secrets: {
    GITHUB_TOKEN: Secret.fromRef("env://GITHUB_TOKEN", ["api.github.com"]),
  },
  mounts: {
    "/workspace": Mount.memory(),
    "/repo": Mount.shadow(process.cwd(), {
      hide: [".env", ".git/hooks"],
      writeMode: "ephemeral",
    }),
  },
});

const out = await sb.exec("ls -la /repo");
console.log(out.text());
```

### Official Python SDK (`mabox`)

The zero-dependency Python 3.9+ SDK ([sdk/python](../sdk/python/README.md))
provides both synchronous (`Sandbox`) and native `asyncio` (`AsyncSandbox`)
clients with the same defaults (`MABOX_ENDPOINT` or `http://127.0.0.1:8080`):

```python
from mabox import AsyncSandbox, Mount, Sandbox, Secret, allow_hosts

with Sandbox.create(
    network=allow_hosts(["api.github.com"]),
    secrets={"GITHUB_TOKEN": Secret.from_ref("env://GITHUB_TOKEN", ["api.github.com"])},
    mounts={"/workspace": Mount.memory()},
) as sb:
    print(sb.exec("uname -a").text())

async def run_async() -> None:
    async with await AsyncSandbox.create(labels={"env": "dev"}) as sb:
        proc = sb.exec(["pytest", "-q"], stream=True)
        async for line in proc.lines():
            print(line)
```

## Native Runtime & Storage Notes

- **`apple-vz` (macOS)**: Compiles and ad-hoc signs the embedded Swift
  `Virtualization.framework` helper (`com.apple.security.virtualization`) into
  `<state_dir>/vz/bin/` on first use. Each microVM boots the local Linux kernel
  directly into the Rust PID 1 `mabox-guest-agent` over an APFS CoW
  (`clonefile`) ext4 rootfs, speaks the exact same persistent keep-alive
  Virtio-VSOCK guest protocol (`1024` pooled exec/fs, `1025` `mabox-proxy`,
  `1026` TCP ingress `port-forward`, `1027` native interactive PTY `shell`) with zero guest NIC, mounts `Mount.shadow(...)` in O(1) via
  read-only `VirtioFS + overlayfs` (falling back to `cp -a` if `overlay` is
  absent), honors cloud `ProfileCatalog` trimming and fail-closed CPU-arch
  checkpoint validation, optionally attaches Rosetta 2 (`MABOX_VZ_ROSETTA=1`)
  for x86_64 Linux binaries on Apple Silicon, pre-bakes reusable golden
  hardware snapshots (`vmstate.vz` + APFS CoW rootfs), evicts paused VMs to
  disk at 0 MiB RAM (`evict_on_pause`), and progressively reclaims idle guest
  RAM via `virtio-balloon` under host memory pressure.
- **`linux-ns` (Linux without `/dev/kvm`)**: Runs daemonless Linux
  `user`/`mount`/`pid`/`ipc`/`uts` namespaces (`--net` for air-gapped deny-all)
  over CoW reflink rootfs clones (`clone_file_cow`) with host `mabox-proxy`.
- **`wsl` (Windows)**: Uses native Windows Hyper-V / WSL2 with a persistent
  in-WSL2 socket exec agent (avoiding per-exec `wsl.exe` spawn overhead),
  `cp --reflink=auto` CoW checkpoints/forks, and host `mabox-proxy`.
- **SQLite + LocalFS CoW**: `mabox dev` defaults to `<state_dir>/control.db`
  (SQLite WAL, 256 MiB mmap, dedicated single-writer group commit, wait-free
  `papaya` read tables) behind the same `ControlRepository` trait as cloud
  PostgreSQL. Pass `--store lsm` to use `fjall` LSM (`control.lsm`) instead.

## Container Runtime Mapping Notes

- When a spec or profile references a Firecracker raw disk path (such as
  `/rootfs.ext4`), `ContainerRuntime` transparently maps it to
  `MABOX_LOCAL_DEFAULT_IMAGE` (default `alpine:3.20`, overridable via
  `mabox dev --default-image <image>` or `--image <oci-image>`).
- `pause` / `snapshot` / `fork` / `transaction()` rollback map to container
  pause + committed checkpoint images under `<state_dir>/container-checkpoints`,
  preserving filesystem state and sandbox policy across forks and rollbacks.
- `policy.secrets` and `policy.network.allowed_hosts` / `blocked_hosts` are
  enforced by the exact same `mabox-proxy` engine over a loopback/gateway TCP
  listener with an ephemeral CA copied to `/etc/mabox/proxy-ca.pem`; plaintext
  secrets stay strictly in host memory.
- `Mount.shadow(...)` strips `hide_paths` on the host and copies the sanitized
  tree into the container's overlay layer, so shadow workspaces work even on
  Colima / remote Docker daemons without host bind-mount sharing and are
  captured automatically by `checkpoint()`, `fork()`, and `transaction()`
  rollbacks.

## Dynamic OCI Templates (`mabox template`)

`mabox dev` shares the exact same `/v1/templates` registry and sharded worker
dispatch loop as cloud `mabox-control-server` + `mabox-node-agent` (via
in-process `DirectControlTransport`):

```bash
# Build a template from any OCI image (public or private)
mabox template build py-ds \
  --from python:3.12-slim \
  --allow-build-host pypi.org \
  --allow-build-host files.pythonhosted.org \
  --run "pip install --no-cache-dir numpy" \
  --workdir /workspace

# Inspect and list templates
mabox template ls
mabox template inspect py-ds

# Launch a runtime sandbox with completely isolated (air-gapped) network policy
mabox run --template py-ds --deny-network -- python3 -c "import numpy; print(numpy.__version__)"
```

See [ADR-011](adr/ADR-011-oci-template-builder.md) for the full design.

## Per-Sandbox Disk Sizing

Configure per-sandbox writable rootfs sizes (`64..=1_048_576` MiB) on creation
or disk-mode restore/fork, and preserve workspace state across runs with
checkpoints:

```bash
# Launch a sandbox with a 4 GiB writable rootfs
mabox create --id agent-a --disk-size-mib 4096
mabox exec agent-a -- sh -c "echo persisted > /workspace/state.txt"

# Pause to commit a durable checkpoint, then fork or restore later
mabox pause agent-a
mabox fork agent-a --id agent-b --mode disk --disk-size-mib 8192
mabox exec agent-b -- cat /workspace/state.txt
```

## Multi-Tenant API Keys, Quotas & Native TLS/mTLS (`mabox key`, `mabox quotas`)

Admin tokens can mint tenant-scoped RBAC API keys (`admin`, `tenant`, `builder`,
`readonly`), inspect live tenant quotas, and connect over custom-CA HTTPS or
mutual TLS:

```bash
# Mint a tenant-scoped builder key and inspect tenant quota consumption
mabox key create --tenant acme --role builder --id acme-ci --expires-in-secs 86400
mabox key ls --tenant acme
mabox quotas --tenant acme
mabox key rm acme-ci

# Connect to a native rustls TLS/mTLS control server
export MABOX_ENDPOINT=https://mabox-control.example.com:8443
export MABOX_TLS_CA_FILE=/etc/mabox/ca.pem
export MABOX_TLS_CLIENT_CERT_FILE=/etc/mabox/client.pem
export MABOX_TLS_CLIENT_KEY_FILE=/etc/mabox/client.key
mabox quotas
```

## Optional `virtio-net`/TAP L3 Networking (`--network-mode tap`, `--net-rule`)

Sandboxes default to air-gapped zero-NIC mode (HTTP/HTTPS via `mabox-proxy` over
`virtio-vsock`). On Linux Firecracker workers with `MABOX_TAP_NETWORKING=true`,
opt individual sandboxes into raw L3 TCP/UDP networking with native `nftables`
CIDR/port firewalling and anti-SSRF blocking:

```bash
# Allow git-over-SSH to GitHub CIDR + DNS while blocking all other L3 egress and private/IMDS IPs
mabox create --id ssh-agent \
  --network-mode tap \
  --net-rule egress:allow:140.82.112.0/20:tcp:22 \
  --net-rule egress:allow:1.1.1.1/32:udp:53 \
  --allow-host api.github.com \
  --secret GITHUB_TOKEN=env://GITHUB_TOKEN@api.github.com
```

## Live Streaming Exec, Signal/Cancel & Tar Archives (`exec --stream`, `kill`, `archive`)

Both `mabox dev` and cloud `mabox-control-server` support live streaming stdout/stderr,
detached process cancellation/signaling, direct binary `mabox cp` (no `/bin/sh` base64),
and streaming tar workspace upload/download:

```bash
# Stream stdout/stderr chunks live as the command executes
mabox exec dev-agent --stream -- pytest -q

# Launch a detached command and signal or kill its guest process group
OP_ID=$(mabox exec dev-agent --detach -- sleep 60)
mabox kill "$OP_ID" --signal SIGTERM

# Stream a local directory or .tar archive directly into/out of the sandbox
mabox archive upload dev-agent ./project /workspace --create-parents
mabox archive download dev-agent /workspace ./exported-workspace
```

In `@mabox/sdk`:

```ts
// Live streaming exec + process-group cancellation
const proc = sb.exec(["pytest", "-q"], { stream: true });
for await (const line of proc.lines()) {
  console.log(line);
}
await proc.signal("SIGTERM"); // or proc.cancel() / proc.kill("SIGKILL")

// Direct binary FS + streaming tar archives (no edge proxy required)
await sb.fs.writeFile("/workspace/data.bin", new Uint8Array([0, 1, 255]), {
  createParents: true,
});
await sb.fs.uploadArchive("/workspace", tarBytes, { createParents: true });
const exportedTar = await sb.fs.downloadArchive("/workspace");
```

## Labels, Paginated Listing & Observability (`ps`, `ops`, `/metrics`)

Attach key-value metadata labels at creation time, query paginated sandboxes or
operations with filters, and inspect Prometheus metrics directly from `mabox dev`
or cloud deployments:

```bash
# Create a labeled sandbox
mabox create --id worker-1 --label env=dev --label team=agents

# Paginated, filtered sandbox & operation listings
mabox ps --status running --label env=dev --limit 20
mabox ps --all
mabox ops --sandbox worker-1 --kind exec --phase succeeded --limit 20

# Scrape Prometheus metrics locally
curl -s http://127.0.0.1:8080/metrics | head -n 20
```

In `@mabox/sdk`:

```ts
await using sb = await Sandbox.create({
  labels: { env: "dev", team: "agents" },
});
const page = await sb.client.listSandboxes({
  status: "running",
  labels: { env: "dev" },
  limit: 25,
});
const ops = await sb.client.listOperations({
  sandbox: sb.id,
  kind: "exec",
  limit: 25,
});
```

## Stateful FaaS, Middleware Volumes, `mabox compose`, `Dockerfile` & Docker API Shim

`mabox` runs stateful middleware (Postgres, Redis, MinIO) and multi-service stacks identically on laptops (`apple-vz`, `linux-ns`, `wsl`) and cloud KVM (`firecracker`):

### Persistent Volumes & Scale-to-Zero OCI Services

```bash
# Manage persistent CoW volumes (ext4/xfs block disks on apple-vz & firecracker)
mabox volume create pgdata --size-mib 2048
mabox volume ls

# Launch an OCI middleware service with persistent volume, port publishing, and idle autopause
# Incoming TCP connections to 127.0.0.1:5432 auto-wake paused sandboxes transparently
mabox create --id pg-dev \
  --image postgres:16-alpine \
  --service \
  --env POSTGRES_PASSWORD=secret \
  --volume pgdata:/var/lib/postgresql/data \
  --publish 5432:5432 \
  --autopause 60s

# Inspect live supervised service logs or fork the entire stateful VM + volume in O(1) CoW
mabox logs pg-dev
mabox pause pg-dev
mabox fork pg-dev --id pg-branch
```

### Zero-`sudo` `vsock` `PrivateMesh` & `mabox compose`

Services in a compose stack share a host-managed `PrivateMesh` over `virtio-vsock` (`HOST_MESH_VSOCK_PORT = 1030`) with zero guest NIC and zero `sudo`, preserving memory snapshot portability across `pause` / `resume` / `fork`:

```bash
mabox compose -f compose.yaml up
mabox compose ps
mabox compose logs app
mabox compose exec postgres psql -U postgres

# Checkpoint or branch an entire multi-service stack (PrivateMesh + VMs + CoW volumes)
mabox compose snapshot baseline
mabox compose fork baseline --as experiment-1
mabox compose down -v
```

### Native `Dockerfile` Builds (`mabox template build -f`)

```bash
# Default native zero-daemon frontend (works on macOS apple-vz & Linux without Docker/BuildKit)
mabox template build my-app -f ./Dockerfile --context . --build-arg PY_VER=3.12

# Optional isolated BuildKit runner VM on Linux Firecracker hosts
mabox template build my-app -f ./Dockerfile --build-engine buildkit
```

### Opt-In Docker Engine API Shim (`~/.mabox/docker.sock`) & Zero-Config `*.mabox.localhost`

`mabox dev` remains zero-config by default. Pass `--docker-sock` (or run `mabox docker-shim`) to expose a scoped Docker Engine API Unix socket and automatically register the `mabox` Docker CLI context (`--use-context` also sets it as the active context):

```bash
# Start local dev server with Docker Engine API socket & register `mabox` Docker context
mabox docker-shim
# Or make `mabox` your active Docker context immediately:
# mabox docker-shim --use-context

# Switch once with standard Docker CLI (no per-shell DOCKER_HOST needed)
docker context use mabox

# Standard Docker workflow: build, tag, run, attach/logs -f, pause/unpause, restart, prune
docker build -t my-app:dev .
docker run -d --name redis -p 6379:6379 -v redis-data:/data redis:7-alpine
docker run --rm alpine:3.20 echo "hello from mabox"
docker ps
docker exec redis redis-cli ping
docker logs -f redis
docker pause redis && docker unpause redis   # backed by native mabox memory pause/resume
docker restart redis
docker stop redis && docker container prune

# Zero-config local domains (RFC 6761, zero /etc/hosts, zero sudo, auto-wakes paused sandboxes)
curl http://my-app.mabox.localhost:8080/
curl http://8080-my-app.mabox.localhost:8080/

# Mix Docker CLI with mabox-native O(1) CoW branching by Docker container name
mabox fork redis --id redis-branch
```

Unsupported privileged or host-namespace options (`--privileged`, `--network=host`, `--pid=host`, `--cap-add`, `docker.sock` DinD bind mounts, Swarm, and `docker push`) fail closed with `501 Not Implemented`.





