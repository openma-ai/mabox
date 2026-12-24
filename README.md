<img src="assets/icon.svg" width="64" height="64" alt="">

# mabox

Cloud-first, strongly isolated sandbox primitives for rollouts and durable agent services.

The current milestone is a cloud semantic MVP with a standard guest filesystem,
vsock command execution, durable PostgreSQL control metadata, remote CAS-backed
checkpoint restore, pause/resume that preserves guest memory, metadata-only fork,
lease renewal windows, and autopause reconciliation. The single-node deployment
uses the same API boundaries as the cloud deployment.

## Quickstart

### 1. Install `mabox`

**Prebuilt CLI binary** ([`scripts/install.sh`](scripts/install.sh) downloads `mabox-<tag>-<target>.tar.gz` from [GitHub Releases](https://github.com/openma-ai/mabox/releases/latest) for `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, and `aarch64-unknown-linux-gnu`, and verifies its `.sha256` checksum):

```bash
curl -fsSL https://raw.githubusercontent.com/openma-ai/mabox/main/scripts/install.sh | sh
```

To pin a release tag, custom install directory, or install the prebuilt Linux server binaries (`mabox-control-server` + `mabox-node-agent`) alongside the CLI:

```bash
curl -fsSL https://raw.githubusercontent.com/openma-ai/mabox/main/scripts/install.sh \
  | MABOX_VERSION=v0.1.0 MABOX_INSTALL_DIR=/usr/local/bin sh

# Linux x86_64/aarch64 cloud-node bootstrap (CLI + control-server + node-agent; use MABOX_VERSION=nightly for main):
curl -fsSL https://raw.githubusercontent.com/openma-ai/mabox/main/scripts/install.sh \
  | sh -s -- --with-server
```

**Or build from source** (requires Rust 1.100; works on macOS, Linux, and Windows):

```bash
git clone https://github.com/openma-ai/mabox.git
cd mabox
cargo install --path crates/mabox-cli --locked
# Or run without installing:
# cargo run -p mabox-cli --bin mabox --locked -- --help
```

### 2. Check host readiness and start the local dev server

`mabox dev` starts a single-process local server on `http://127.0.0.1:8080` running the same HTTP API and `ControlPlane`/`NodeAgent` state machine as cloud deployments (embedded SQLite + LocalFS CoW, auto-selecting `firecracker`, `apple-vz`, `linux-ns`, `wsl`, or `container`).

```bash
# Check which local isolation backend is ready on your machine
mabox doctor

# First-time setup for native Apple VZ / Linux namespace artifacts (~/.mabox/artifacts);
# skip if Docker/Podman or KVM Firecracker artifacts are already ready.
# From a git checkout:
mabox init
# Or from a prebuilt guest artifacts bundle (aarch64 or x86_64):
# mabox init --url https://github.com/openma-ai/mabox/releases/latest/download/mabox-guest-artifacts-linux-aarch64.tar.gz

# Start the local dev server (keep running in this terminal)
mabox dev
```

### 3. Run a sandbox end to end

In a second terminal:

```bash
# Run a one-off ephemeral sandbox (auto-destroyed on exit)
mabox run -- echo "hello from mabox"

# Create a persistent sandbox, execute a command, 1-step live-fork, and clean up
mabox create --id demo
mabox exec demo -- uname -a
mabox fork demo                 # 1-step live CoW fork (ephemeral checkpoint auto-reclaimed on stop)
mabox fork demo --count 3       # 1 -> N parallel fan-out from a single live checkpoint
mabox pause demo --checkpoint cp-1
mabox resume demo
mabox ps
mabox rm demo
```

See the [Local Development Guide](docs/local-dev.md) for shadow mounts, secret injection, interactive `mabox shell`, port forwarding, and OCI templates, or connect with the zero-dependency [TypeScript SDK](sdk/ts/README.md) and [Python SDK](sdk/python/README.md).

## Project status

The project is in the cloud semantic MVP phase. Performance tuning and specialized
filesystem backends follow after the durable lifecycle contract is exercised in a
real Linux/KVM lane.

- [ADR-001](docs/adr/ADR-001-sandbox-runtime-architecture.md) records the runtime architecture.
- [ADR-002](docs/adr/ADR-002-durable-layer-store.md) records the durable layer and checkpoint store.
- [ADR-003](docs/adr/ADR-003-native-control-plane.md) records the native cloud control-plane boundary.
- [ADR-004](docs/adr/ADR-004-native-executable-boundary.md) records the executable and restart boundary.
- [ADR-008](docs/adr/ADR-008-shared-template-lazy-memory-fast-path.md) records the shared-template lazy-memory fast path (`mabox-ublk-daemon`).
- [ADR-010](docs/adr/ADR-010-local-dev-parity.md) records the cloud-native & cross-platform local-dev parity contract.
- [ADR-011](docs/adr/ADR-011-oci-template-builder.md) records the pure-Rust OCI template builder, dynamic template registry, and build/runtime policy decoupling.
- [ADR-012](docs/adr/ADR-012-native-release-and-sla-architecture.md) records the native release management, live upgrade (`mabox-vm-shim` + Surge-and-Drain), compatibility matrix, and Day-1 SLA architecture.
- [RFC-0001](docs/rfcs/0001-strong-isolated-resumable-sandbox.md) defines the first public feature.
- [ROADMAP](ROADMAP.md) describes the current delivery sequence.
- [Local development](docs/local-dev.md) documents `mabox doctor`, `mabox dev`, and cross-platform local sandboxes on macOS, Windows, and Linux.
- [Native daemon](docs/daemon.md) documents the runnable single-node JSONL entry point.
- [Control server](docs/control-server.md) documents the cloud control-only entry point.
- [Kubernetes deployment](docs/deployment.md) documents Helm profiles, KVM preflight, and cloud transport boundaries.
- [Testing](docs/testing.md) documents the Linux/KVM evidence lane and opt-in GKE E2E.

The runtime has no LocalProcess fallback. Production and cloud deployments
strictly require Firecracker microVMs on Linux `/dev/kvm` backed by PostgreSQL
and S3/GCS. For local developer workstations on macOS, Windows, and Linux
without KVM, `mabox dev` (in `mabox-cli`) exposes the **exact same HTTP API and
`ControlPlane`/`NodeAgent` state machine** via a dependency-inverted
`ControlRepository` (embedded SQLite WAL + group commit by default, or `--store lsm`)
and LocalFS CoW storage, automatically selecting OS-native isolation backends
(`FirecrackerRuntime` on Linux KVM, `AppleVzRuntime` via macOS
`Virtualization.framework` with Virtio-VSOCK and APFS CoW, `LinuxNamespaceRuntime`
on Linux without KVM, `WslRuntime` on Windows Hyper-V/WSL2, or optional
`ContainerRuntime` fallback). See [docs/local-dev.md](docs/local-dev.md).

The current storage slice provides a local SHA-256 layer store, hot and warm
cache tiers, sandbox-private writable rootfs materialization, 4 KiB block-level
incremental disk deltas (`writable_delta`), packed incremental memory diffs with
automatic layer compaction (`MABOX_MAX_MEMORY_LAYERS`), built-in zero-lock
Linux `userfaultfd` lazy-memory restore (`mabox-uffd`) plus an optional
ADR-008 shared-memory `ublk` provider daemon (`mabox-ublk` / `mabox-ublk-daemon`)
for cross-sandbox template page deduplication, checkpoint manifests,
pins, and recoverable GC. Its `ArtifactBackend` contract mirrors immutable blobs
and checkpoint manifests to an object service, while `LayerStore` keeps the
node-local cache. Firecracker launch and restore use this store instead of
copying rootfs and checkpoint files into runtime directories.

For agent workloads, `mabox-node` embeds a zero-lock `virtio-vsock` HTTP/HTTPS
egress allowlist and TLS MITM placeholder secret injection proxy (`mabox-proxy`,
with zero guest NIC required, SSRF/DNS-rebinding defense, and cross-host secret
exfiltration blocking), streaming `exec` with `env`/`timeout_ms` plus native
binary filesystem RPCs (`ReadFile`/`WriteFile`/`StatPath`/`ListDir`) over
vsock, workload-aware `RuntimeProfile` trimming (`GET /v1/profiles`), and
zero-dependency official SDKs for TypeScript ([sdk/ts](sdk/ts/README.md)) and
Python ([sdk/python](sdk/python/README.md)).

The native control slice is implemented in `mabox-control`. Its PostgreSQL
backend persists sandbox intent, leases, revisions, operations, policies, audit
events, and node assignments. Idempotency keys and runtime-generation plus
node-fence tokens make retries and stale node commands safe. Native guest
`exec` requests are durable operations with bounded result persistence and the
same fence checks. `mabox-node` exposes a loopback adapter that applies the same
command and event protocol to the Firecracker-backed node agent. `mabox-daemon`
wires that control state machine to a Firecracker loopback node over stdio or a
Unix socket for the single-node path.

The first executable boundary is `mabox-daemon`. It provides a native JSONL
stdio or Unix-socket API and requires a Linux host with readable and writable
`/dev/kvm`. The separate `mabox-node-agent` executable supports both the
framed worker protocol and cloud control polling, pairing per-sandbox
`mabox-vm-shim` UDS reattach + side-by-side `MaboxMux` stream draining (Track A
zero-pause agent upgrades) with control-plane-coordinated immutable
Surge-and-Drain wave rollouts, multi-slot Firecracker compatibility, and
`<10s` SLO auto-rollback (Track B; see [ADR-012](docs/adr/ADR-012-native-release-and-sla-architecture.md)).

## Development

The workspace requires the pinned Rust 1.100 toolchain.

```bash
scripts/ci.sh all
```

Run `scripts/ci.sh full` when cargo-deny and cargo-llvm-cov are installed.
The full command also compiles benchmark targets and enforces the coverage
baseline. See [docs/ci.md](docs/ci.md) for the CI layout and the trusted KVM
integration lane.

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
