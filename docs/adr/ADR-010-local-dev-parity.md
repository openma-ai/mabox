# ADR-010 Cloud-Native & Cross-Platform Local-Dev Parity

- Status: Accepted
- Date: 2026-12-02

## Context

`mabox` is a cloud-first sandbox platform whose production isolation boundary is
Firecracker microVMs on Linux KVM (`/dev/kvm`), backed by a lock-free HTTP
control plane (`mabox-control`), durable PostgreSQL metadata, and remote
CAS/object checkpoint storage.

Developer workstations predominantly run macOS, Windows, or Linux without
nested KVM or pre-built Firecracker artifacts. Previously:

1. Core crates (`mabox-storage`, `mabox-firecracker`, `mabox-node`,
   `mabox-daemon`, `mabox-guest-agent`) had unconditional Unix-only imports and
   could not compile on Windows.
2. There was no local developer CLI or single-process HTTP mode. The JSONL
   `mabox-daemon` lacked HTTP, policies, profiles, and SDK compatibility,
   creating API divergence from `mabox-control-server`.
3. Non-Linux hosts had no isolated local runtime backend.

## Decision

Keep **one external HTTP API** and **one core state machine** across cloud and
local development, while making the `RuntimeControl` execution backend pluggable
under strict cloud fail-closed guardrails:

1. **Dependency-Inverted Control Plane (`mabox_control::ControlRepository`)**:
   - The standalone `mabox-control-server` binary and the single-process local
     `mabox dev` server run the exact same `ControlServer` implementation,
     routes, schemas, lock-free long-polling notifiers, background reaper, and
     `ControlPlane` state machine against an abstract async
     `Arc<dyn ControlRepository>` trait.
   - Cloud uses `NormalizedPostgresStore` (PostgreSQL); local `mabox dev`
     defaults to embedded high-performance `SqliteStore` (`~/.mabox/state/control.db`,
     WAL + 256 MiB mmap + dedicated single-writer group-commit batching +
     wait-free `papaya` read index, matching PostgreSQL's 8-table normalized
     schema) with optional `--store lsm` (`LsmStore` / `fjall` v3).
   - Artifact & checkpoint storage similarly inverts `ArtifactBackend` /
     `ObjectStore`: cloud uses S3 / GCS, while local dev uses
     `LayerStore::open_local_fs` + `clone_file_cow` (APFS `clonefile`, XFS/Btrfs
     `FICLONE`, ReFS block clone).
2. **Unified Sharded Worker, Persistent VSOCK & High-Density Scaling**:
   - Both cloud `mabox-node-agent` (`HttpControlTransport`) and embedded local
     `mabox dev` (`DirectControlTransport`, zero JSON serialization in-process)
     run the exact same `mabox_node::run_sharded_worker` 64-shard engine,
     guaranteeing identical revisions, idempotency keys, generations, fence
     tokens, profile validation, balloon reclaim, and parallel shutdown drain.
   - Both `FirecrackerRuntime` and `AppleVzRuntime` share the same Rust PID 1
     `mabox-guest-agent` (zero shell forks, safe zombie reaping) over
     persistent keep-alive Virtio-VSOCK connection pools (`GuestAgentClient` +
     lock-free `ConcurrentExecHandle`), eliminating per-exec handshakes.
   - `AppleVzRuntime` mirrors cloud `ProfileCatalog` trimming (`kernel_ref`,
     `rootfs_ref`, `boot_args`, `golden_snapshot`, `evict_on_pause`,
     `balloon_mib`), mounts `MountKind::Shadow` in O(1) via read-only
     `VirtioFS + overlayfs` (preserving lowerdirs across pause/fork via APFS
     CoW), enforces fail-closed CPU architecture guardrails on checkpoints and
     golden templates, and supports optional Rosetta 2 (`MABOX_VZ_ROSETTA=1`).
   - Dual-architecture TCK conformance suites (`repository_tck` for every
     `ControlRepository` backend and `runtime_tck` for `RuntimeControl`
     backends) enforce identical behavior across cloud and local code paths.
3. **OS-Native `ManagedRuntime` Backends with Fail-Closed Cloud Boundary**:
   - Cloud mode (`MABOX_PROFILE=cloud` or `MABOX_CLOUD_ONLY=true`) strictly
     forbids any non-Firecracker backend and fails closed without `/dev/kvm`.
   - Local development (`mabox dev` / `MABOX_RUNTIME=auto`) automatically
     selects the strongest OS-native backend available before falling back to
     containers:
     - **Linux with `/dev/kvm`**: `FirecrackerRuntime` (KVM microVM)
     - **macOS**: `AppleVzRuntime` (Apple built-in `Virtualization.framework`
       Linux microVM + Virtio-VSOCK 1024/1025/1026 running the exact same
       `mabox-guest-agent` & `mabox-proxy` + APFS `clonefile` CoW + macOS 14+
       ARM64 hardware `saveMachineStateTo` / `restoreMachineStateFrom`)
     - **Linux without `/dev/kvm`**: `LinuxNamespaceRuntime` (daemonless
       Linux `user`/`mount`/`pid`/`ipc`/`uts`/`net` namespaces + LocalFS CoW
       reflinks + `mabox-proxy`)
     - **Windows**: `WslRuntime` (native Hyper-V / WSL2 Linux microVM +
       persistent in-WSL2 socket exec agent + CoW reflinks + `mabox-proxy`)
     - **Optional fallback**: `ContainerRuntime` (`docker` / `podman`, explicit
       `--runtime container` or fallback when native VM artifacts have not yet
       been initialized via `mabox init`).
   - Every backend implements the full `RuntimeControl` lifecycle
     (`launch_with_policy`, `exec`, `pause`, `snapshot`, `restore`,
     `restore_from` / `fork`, `resume`, `destroy`), built-in `mabox-proxy`
     egress allowlisting and placeholder secret injection, and built-in
     `memory` / `host_path` / `shadow` (`hide_paths`) mounts.
   - There is still **no** unisolated `LocalProcess` fallback.
4. **Unified CLI (`mabox`) & Zero-Config SDK Defaults**:
   - `mabox` provides `doctor`, `init` (100% zero-Docker: verified prebuilt
     tarball download via `--url` or native `rust-lld` + Alpine HTTPS +
     ephemeral Apple VZ / native Linux `ext4` self-bootstrap), `dev`,
     `create`/`up`, `run`, `exec`, `pause`, `resume`, `fork`, `rm`, `ps`,
     `nodes`, `profiles`, `inspect`, `cp`, native interactive PTY `shell`
     (VSOCK port `1027` across `apple-vz`/`firecracker`, plus `linux-ns`/`wsl`/
     `container`), and air-gapped TCP `port-forward` (VSOCK port `1026`).
   - Both `mabox` CLI and `@mabox/sdk` default to `MABOX_ENDPOINT` or
     `http://127.0.0.1:8080`, so switching from local dev to cloud requires
     only updating endpoint and token environment variables.

## Consequences

- Every workspace crate compiles cleanly across Linux, macOS, and Windows.
- Local agents, CLI scripts, and `@mabox/sdk` programs exercise the exact same
  HTTP contract, revisions, policies, checkpoint/fork semantics, and metering
  as cloud deployments.
- Production cloud clusters retain strict Firecracker + `/dev/kvm` hardware
  isolation with zero weaker fallback paths.
