# ADR-012 Native Release Management, Live Upgrade & Day-1 SLA Architecture

- Status: Accepted
- Date: 2026-12-02

## Context

`mabox` already delivers a native control plane ([ADR-003](ADR-003-native-control-plane.md)),
durable multi-backend metadata ([ADR-005](ADR-005-durable-control-metadata.md),
[ADR-009](ADR-009-control-plane-schema-experiment.md)), incremental CAS checkpoints with
lazy `userfaultfd` restore ([ADR-006](ADR-006-single-read-checkpoint-publication.md),
[ADR-007](ADR-007-incremental-memory-baseline.md),
[ADR-008](ADR-008-shared-template-lazy-memory-fast-path.md)), cross-platform local-dev
parity ([ADR-010](ADR-010-local-dev-parity.md)), pure-Rust OCI templates
([ADR-011](ADR-011-oci-template-builder.md)), Active-Active reverse-tunnel edge ingress
(`mabox-edge-proxy`), and an embedded HA autoscaler.

However, **release management and zero-downtime live upgrades are not yet designed into the
system**. In a stateful microVM sandbox cloud, naive rolling restarts destroy production
SLA because five tightly coupled layers must evolve without breaking running VMs,
in-flight streaming sessions, or historical snapshots.

### Audited Day-1 SLA Hazards in the Current Codebase

1. **Abrupt Control Plane Termination & Unversioned DDL**
   - `mabox-control-server` (`crates/mabox-control/src/http_server.rs`) binds via
     `serve_on_listener` with a never-signaled `watch::channel(false)` and installs no
     `SIGTERM`/`SIGINT` handler. Releasing a new control revision immediately drops
     in-flight HTTP requests, 25s `/v1/node/poll` long-polls, `?wait_ms=` waiters, and
     NDJSON `exec/stream` responses without flipping `/readyz` to `503`.
   - `NormalizedPostgresStore` (`crates/mabox-control/src/normalized_postgres.rs`) and
     `SqliteStore` apply a monolithic `SCHEMA_SQL` blob at startup with no migration
     ledger, no forward/backward (`N / N+1`) compatibility enforcement, and no rollback
     safety gate.
2. **Abrupt Edge Proxy Termination Severs Live Sessions**
   - `mabox-edge-proxy` (`crates/mabox-proxy/src/bin/mabox-edge-proxy.rs`) sleeps in an
     infinite loop without handling `SIGTERM`; `EdgeProxyHandle::shutdown()` and
     `DELETE /v1/edge/{edge_id}` are never called on exit.
   - `crates/mabox-proxy/src/edge_proxy.rs` handles `/healthz` and `/readyz` identically
     (`200 OK`) with no draining state, severing active preview WebSockets, noVNC/KasmVNC,
     interactive PTYs, and `/_mabox/agent/*` tunnels on every edge rollout.
   - The Helm chart (`deploy/helm/mabox/templates/`) lacks a first-class
     `edge-deployment.yaml` and `PodDisruptionBudget` for `mabox-edge-proxy`.
3. **Worker Agent Upgrades Kill Live MicroVMs and Mark Sandboxes `Failed`**
   - On `SIGTERM`, `drain_single_node` (`crates/mabox-node/src/worker.rs`) pauses running
     VMs locally with synthetic `preempt-*` IDs and destroys them **without posting
     committed checkpoints back to `mabox-control` or migrating sandboxes to peer nodes**.
   - On startup, `mabox-node-agent` runs `cleanup_orphaned_processes()` (killing surviving
     Firecracker PIDs) and polls with `restarted: true`, causing `mabox-control` to mark
     every assigned sandbox `Failed ("node agent restarted before runtime reattach")`.
   - Structurally, `FirecrackerRecord` (`crates/mabox-node/src/lib.rs`) hosts both
     `UffdServerHandle` (`mabox-uffd`) and `ProxyServerHandle` (`mabox-proxy` egress +
     host-memory secret injection) **inside the `mabox-node-agent` process**. Restarting
     `mabox-node-agent` therefore kills active lazy page-fault servicing and guest egress
     even if the Firecracker child PID survives.
4. **Missing First-Class Node Drain State & Release-Aware Fleet Orchestration**
   - `PersistedNode` has no `release_id`, `drain_state`, or `supported_compat_classes`.
   - Kubernetes `node-daemonset.yaml` uses the default `RollingUpdate` strategy, which
     terminates pods (and their entire cgroup, including Firecracker children) without
     consulting `mabox-control`.
   - Serverless GCE `mabox-autoscaler` (`crates/mabox-control/src/autoscaler.rs`) has no
     concept of `desired_release_id`; warm seed nodes (`min_nodes >= 1`) never rotate
     automatically, and `gce-worker-startup.sh` downloads artifacts without immutable
     SHA-256 manifest verification.
5. **Missing MicroVM Snapshot, CPU Template & Protocol Compatibility Matrix**
   - `CheckpointManifest` (`crates/mabox-storage/src/lib.rs`) records `schema_version: 1`
     but omits Firecracker version / snapshot ABI, CPU template, guest kernel digest, and
     guest-agent wire version.
   - `MachineConfig` (`crates/mabox-firecracker/src/lib.rs`) does not configure a portable
     Firecracker CPU template (`T2`, `T2S`, `T2CL`, `T2A`, `V1N1` or custom CPU config),
     even though [deployment.md](../deployment.md) mixes Intel `c3-highcpu` (Sapphire
     Rapids), `n4-highcpu` (Emerald Rapids), and `n2` (Cascade/Ice Lake) workers — risking
     cross-host `LoadSnapshot` failures or guest `SIGILL`/kernel panics during live
     migration or release drains.
   - `crates/mabox-proxy/src/edge_agent.rs` enforces strict equality
     (`frame.version != GUEST_PROTOCOL_VERSION`) instead of range negotiation, meaning any
     bump to `mabox-protocol` breaks every resumed VM carrying an older guest agent.
6. **No Native Progressive Rollout, Golden Snapshot Gate, or Automated Rollback**
   - There is no durable rollout state machine, canary wave promotion, automated Golden
     Snapshot re-baking before ABI-changing rollouts, or SLO-driven automatic freeze and
     rollback.

## Design Goals & Day-1 SLA Commitments

`mabox` treats **release safety as a core control-plane invariant**, designed natively
from Day 1 with **full parity across Serverless (Cloud Run + GCE KVM) and Kubernetes
(Helm / GKE)** and zero dependency on Kubernetes CRDs or external service meshes:

| Release Operation | Day-1 SLA Guarantee |
| --- | --- |
| Control Plane release (`mabox-control-server`) | **0 dropped in-flight requests**, 0 failed worker heartbeats (graceful long-poll wakeup + retry), instant rollback to `N` with zero DB down-migration |
| Edge Proxy release (`mabox-edge-proxy`) | **0 dropped new requests**, **0 severed active WS/PTY/noVNC/agent streams** within drain window (Active-Active `>= 2` replicas per pool) |
| Node Agent binary release (`mabox-node-agent`) | **0 ms VM pause**, **0 dropped UFFD page faults**, **0 severed egress/ingress/PTY streams** via `mabox-vm-shim` UDS Reattach + Side-by-Side Stream Drain (GCE/Bare-metal & in-Pod supervisor); zero-downtime Surge-and-Drain fallback |
| Firecracker / Guest Kernel / Host OS release | **0 killed active sandboxes** via Immutable Surge-and-Drain + compatibility-aware idle-first live checkpoint migration + per-sandbox `disruption_policy` |
| Historical Checkpoint / Golden Snapshot restore across releases | **100% compatibility-checked** before scheduling; multi-slot `[current, previous]` VMM/kernel binaries on workers + automatic canary Golden Snapshot re-bake |
| Bad release blast radius | Bounded to **Canary ring (1 worker / 5% pool)**; automatic SLO gate halts and rolls back within seconds of budget breach |
| Workspace safety invariant | **`#![forbid(unsafe_code)]`** preserved across every crate (no `unsafe` FD passing or raw pointer hacks) |

## Decision

Introduce a 6-layer **Native Release & Live Upgrade Architecture** spanning
`mabox-protocol`, `mabox-firecracker`, `mabox-storage`, `mabox-proxy`, `mabox-control`,
`mabox-node`, a new lightweight `mabox-vm-shim` binary, `mabox-cli`, `deploy/helm/mabox`,
and `deploy/serverless`.

```text
                       +-------------------------------------------+
                       |    mabox-control (Native Release Brain)   |
                       |  /v1/releases  /v1/rollouts  /v1/version  |
                       |  Node Drain FSM | SLO Gate | Schema Gate  |
                       +------+-------------------+----------------+
                              |                   |
              +---------------+---+           +---+------------------+
              | Serverless Driver |           | K8s Deployment/Hook  |
              | (Cloud Run + GCE  |           | (Helm PDB + OnDelete |
              |  bulkInsert Surge)|           |  + K8s Drain Sync)   |
              +---------+---------+           +----------+-----------+
                        |                                |
        +---------------+--------------------------------+---------------+
        |                                                                |
+-------v-------------------------+      +-------------------------------v--------+
| mabox-edge-proxy (Active-Active)|      | KVM Worker Host (Multi-Slot Artifacts) |
| SIGTERM -> /readyz=503          |      |  +----------------------------------+  |
| -> DELETE /v1/edge/{id}         |      |  | mabox-node-agent (Reattachable)  |  |
| -> Drain active WS/PTY/VNC      |<====>|  |  - Side-by-Side Mux Stream Drain |  |
+---------------------------------+ Mux  |  +---------------+------------------+  |
                                         |                  | shim.sock (UDS)     |
                                         |  +---------------v------------------+  |
                                         |  | mabox-vm-shim (Per-Sandbox PID)  |  |
                                         |  |  - Firecracker child (slot vX)   |  |
                                         |  |  - mabox-uffd page-fault server  |  |
                                         |  |  - mabox-proxy egress + secrets  |  |
                                         |  +----------------------------------+  |
                                         +----------------------------------------+
```

---

### Layer 1: Immutable Release Bundle, Compatibility Matrix & N/N+1 Contracts

#### 1.1 Immutable `ReleaseManifest`

Every production release is registered as an immutable, content-addressed `ReleaseManifest`
persisted in `ControlRepository` (`mabox_releases`) and mirrored to the artifact object
store (`releases/<release_id>/manifest.json`):

```rust
pub struct ReleaseManifest {
    pub release_id: String,                      // e.g. "2026.12.03-r1" or semver+shortsha
    pub created_unix_ms: u64,
    pub min_schema_version: u32,
    pub max_schema_version: u32,
    pub control_protocol: ProtocolRange,         // [min, max] control<->node HTTP contract
    pub guest_protocol: ProtocolRange,           // [min, max] host<->guest vsock wire version
    pub shim_protocol: ProtocolRange,            // [min, max] node-agent<->mabox-vm-shim UDS
    pub artifacts: ReleaseArtifacts,             // immutable SHA-256 digests + URIs/image digests
    pub runtime_compat: RuntimeCompatSpec,       // Firecracker ABI, CPU template, kernel digest
    pub gce_worker_image: Option<String>,        // pre-baked GCE image name for Serverless
    pub container_images: ReleaseImages,         // control, edge, node, artifacts OCI digests
    pub notes: String,
}
```

Workers and startup scripts (`gce-worker-startup.sh`, Helm `artifact-loader`) verify every
downloaded binary/kernel/rootfs against its SHA-256 digest in `ReleaseManifest` before
activating a slot.

#### 1.2 Portable CPU Template & `RuntimeCompatFingerprint`

- **Firecracker CPU Template Pinning (`crates/mabox-firecracker`)**:
  Extend `MachineConfig` with optional `cpu_template: Option<CpuTemplate>` (supporting
  Firecracker built-in templates `T2`, `T2S`, `T2CL`, `T2A`, `V1N1` and custom
  `PUT /cpu-config` JSON profiles) plus `GET /version` probing. Pools mixing Intel
  generations (such as GCP `c3-highcpu` Sapphire Rapids + `n4-highcpu` Emerald Rapids +
  `n2` Cascade Lake) default to a pool-configured common baseline CPU template so
  snapshots are 100% portable across every node in the pool.
- **Checkpoint & Template Fingerprinting (`crates/mabox-storage`, `crates/mabox-control`)**:
  Add optional (backward-compatible `#[serde(default)]`) `runtime_compat: Option<RuntimeCompatFingerprint>`
  to `CheckpointManifest`, `CheckpointRecord`, and `TemplateRecord`:
  - `arch` (`x86_64` / `aarch64`)
  - `hypervisor` (`firecracker` / `apple-vz` / ...)
  - `hypervisor_version` & `snapshot_abi_version` (from Firecracker `GET /version`)
  - `cpu_template` (or custom CPU config SHA-256)
  - `kernel_digest` (SHA-256 of `vmlinux`)
  - `guest_protocol_version` (`u16`)
  - `compat_class_id`: deterministic short digest of `(arch, hypervisor, snapshot_abi_version, cpu_template, kernel_digest)` used for O(1) scheduler compatibility matching.
- **Multi-Slot Worker Runtime Artifacts**:
  Workers stage artifacts under `/opt/mabox/slots/<compat_class_id>/{firecracker,vmlinux}`
  retaining `[current, previous]` slots (configurable `MABOX_RETAINED_RUNTIME_SLOTS=2`).
  Workers advertise `release_id`, `agent_version`, `protocol_range`, and
  `supported_compat_classes: Vec<String>` in every `/v1/node/poll` heartbeat.
  - When restoring an older checkpoint whose `compat_class_id` is in a `v_new` worker's
    `supported_compat_classes`, `FirecrackerRuntime` launches the matching slot's
    `firecracker` binary and `vmlinux` transparently — zero forced cold reboots.
  - When no matching slot exists on a candidate worker, the scheduler **fails closed**
    before dispatch (`ControlError::IncompatibleRuntimeClass`) rather than crashing
    Firecracker during `LoadSnapshot`.

#### 1.3 Protocol Range Negotiation

- **Guest Vsock (`crates/mabox-protocol`, `crates/mabox-proxy/src/edge_agent.rs`, `crates/mabox-guest-agent`)**:
  Replace strict `frame.version != GUEST_PROTOCOL_VERSION` rejection with `[MIN_SUPPORTED_VERSION..=CURRENT_VERSION]` negotiation. New `Hello` / capability frames remain backward-compatible with v1 guest agents inside historical snapshots.
- **Control Plane Version Headers & `/v1/version`**:
  Add `GET /v1/version` (unauthenticated health-tier metadata returning `release_id`,
  `version`, `git_sha`, `schema_version`, `protocol_range`, `draining`) and emit
  `X-Mabox-Release` and `X-Mabox-Protocol` headers on responses.

#### 1.4 Expand-and-Contract Versioned Database Migrations

Replace the monolithic `SCHEMA_SQL` in `NormalizedPostgresStore` and `SqliteStore` with a
strictly ordered, checksum-verified migration engine (`crates/mabox-control/src/migrations.rs`):

- Ledger table: `mabox_schema_migrations (version INT PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, phase TEXT NOT NULL, applied_unix_ms BIGINT NOT NULL, release_id TEXT NOT NULL)`.
- **Mandatory N / N+1 Coexistence Rule**:
  1. **Expand (Release `N+1`)**: Only additive, non-blocking DDL is permitted (`CREATE TABLE IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS ... DEFAULT ...`, `CREATE INDEX CONCURRENTLY` executed outside transactions with bounded `lock_timeout = '5s'`). Release `N` binaries MUST continue reading and writing without errors against the expanded schema.
  2. **Backfill / Dual-Write (Release `N+1`)**: Optional online batched backfill without table locks.
  3. **Contract (Release `N+2` minimum)**: Dropping deprecated columns/tables is forbidden until 100% of `N` replicas are retired and rollback to `N` is closed.
- **Startup Gate & Standalone Subcommand**:
  - `mabox-control-server migrate --check` / `--apply` runs under a PostgreSQL session advisory lock (`pg_try_advisory_lock`) so multi-replica starts and CI/Helm pre-upgrade Jobs never race on DDL.
  - Startup refuses to serve traffic if DB `schema_version > binary.max_schema_version` (fail-closed protection against accidental downgrade past a Contract boundary) or if `schema_version < binary.min_schema_version` when `MABOX_AUTO_MIGRATE=false`.

---

### Layer 2: Zero-Drop Stateless Plane Releases (`mabox-control-server` & `mabox-edge-proxy`)

#### 2.1 `mabox-control-server` Two-Phase Graceful Shutdown

Wire `SIGTERM`/`SIGINT` into `run_from_env()` and `serve_on_listener_with_tls()`:

1. **Phase 1 — Readiness Drain (`MABOX_CONTROL_DRAIN_PRE_STOP_MS`, default `5000`)**:
   - Flip atomic `ServerRuntime::draining = true` immediately.
   - `GET /readyz` immediately returns `503 Service Unavailable` (`{"ready":false,"draining":true}`) while `GET /healthz` continues returning `200 OK`.
   - Stop background reaper loop and explicitly release the distributed `mabox_autoscaler_state` CAS lease if held by this replica.
   - Immediately notify all `node_notifiers`, `operation_notifiers`, `template_notifiers`, `checkpoint_notifiers`, and `volume_notifiers` so blocked `/v1/node/poll?wait_ms=` and `?wait_ms=` long-polls return promptly with `200 OK` + `Connection: close` + `X-Mabox-Draining: 1` (workers and SDKs reconnect seamlessly to healthy replicas).
2. **Phase 2 — In-Flight Connection Drain (`MABOX_CONTROL_DRAIN_TIMEOUT_MS`, default `25000`)**:
   - Stop accepting new TCP connections after the pre-stop LB propagation delay.
   - Track active HTTP/1.1 keep-alive connections via `hyper`'s graceful shutdown (`conn.graceful_shutdown()`) and wait until `in_flight_requests == 0` or timeout elapses, then flush embedded LSM/SQLite group-commit buffers cleanly before exit.
   - Cloud Run (10s SIGTERM budget): configure `MABOX_CONTROL_DRAIN_PRE_STOP_MS=1500` and `MABOX_CONTROL_DRAIN_TIMEOUT_MS=7000` so Cloud Run finishes cleanly before `SIGKILL`.

#### 2.2 `mabox-edge-proxy` Two-Phase Zero-Drop Stream Drain

Wire `SIGTERM`/`SIGINT` into `crates/mabox-proxy/src/bin/mabox-edge-proxy.rs` and track
active stream counts in `EdgeProxyHandle`:

1. **Phase 1 — Control Deregistration & LB Detach**:
   - Flip atomic `draining = true`: `/readyz` returns `503` (keeping `/healthz` `200`).
   - Immediately call `DELETE /v1/edge/{edge_id}` on `mabox-control-server`. Workers learn of the removal on their next `/v1/node/poll` and stop advertising new sessions to this edge while keeping existing `MaboxMux` tunnels alive.
   - Wait `MABOX_EDGE_LB_DRAIN_DELAY_SECS` (default `10s`) while LB health checks stop routing new public traffic to this replica.
2. **Phase 2 — Active Stream Drain (`MABOX_EDGE_DRAIN_TIMEOUT_SECS`, default `120s`)**:
   - Stop accepting new public TCP connections.
   - Keep existing `MaboxMux` worker tunnels and active public HTTP/WebSocket/PTY/noVNC/`/_mabox/agent/*` streams running until `active_streams == 0` or the drain deadline expires.
   - Send graceful WebSocket Close frames (`1001 Going Away`) to any remaining connections at deadline so clients auto-reconnect transparently to peer Active-Active edge replicas.

---

### Layer 3: Stateful Worker Plane Dual-Track Live Upgrade (The Core Engine)

To achieve the highest possible SLA across **both** fast agent releases and full
VMM/kernel/OS upgrades — on **both** Serverless GCE and Kubernetes — `mabox` implements
two complementary, native tracks governed by a single control-plane Node Lifecycle FSM.

#### 3.1 First-Class Native Node Lifecycle State Machine

Extend `PersistedNode` (across PG17, SQLite, LSM, File/Memory) with:

```rust
pub enum NodeLifecycleState {
    Active,    // healthy, accepting new creates/restores/execs
    Cordoned,  // no new creates/restores; existing sandboxes keep running untouched
    Draining,  // actively evacuating sandboxes according to drain policy & deadline
    Drained,   // active_sandboxes == 0; safe to terminate VM or delete K8s Pod
    Retired,   // terminal tombstone before pruning
}
```

Additional persisted node fields:
- `release_id: String`
- `agent_version: String`
- `supported_compat_classes: Vec<String>`
- `lifecycle_state: NodeLifecycleState`
- `drain_reason: Option<String>`
- `drain_deadline_unix_ms: Option<u64>`
- `reattach_capable: bool`

Control-plane API routes:
- `POST /v1/nodes/{node_id}/cordon`
- `POST /v1/nodes/{node_id}/uncordon`
- `POST /v1/nodes/{node_id}/drain` (`{ "reason", "deadline_ms", "force_after_deadline", "target_release_id" }`)
- `GET /v1/nodes` returns full release, compatibility, drain state, and active/busy/ingress counts.

#### 3.2 Track A — Zero-Pause `mabox-node-agent` Hot Upgrade (`mabox-vm-shim` + Reattach)

To eliminate the structural coupling where restarting `mabox-node-agent` kills
`Firecracker`, `mabox-uffd`, and `mabox-proxy`, introduce a minimal, rarely changed
per-sandbox supervisor binary: **`mabox-vm-shim`** (`crates/mabox-vm-shim`, strictly
`#![forbid(unsafe_code)]`).

**Ownership Split**:

| Responsibility | `mabox-vm-shim` (Per-Sandbox Long-Lived Process) | `mabox-node-agent` (Stateless Reattachable Control Agent) |
| --- | --- | --- |
| Firecracker child process & API socket (`firecracker.sock`) | **Owns** | Controls via `shim.sock` |
| `mabox-uffd` page-fault handler & `MemorySnapshotView` | **Owns** (0ms fault interruption on agent restart) | Configures on create/restore |
| `mabox-proxy` egress allowlist + MITM secret injection (`guest.vsock_1025`) | **Owns** (plaintext secrets stay strictly in shim RAM) | Injects at launch/restore only |
| `guest.vsock` port 1024/1026/1027 endpoints | Stays bound on Firecracker UDS | Connects per-RPC / tunnel stream |
| Control plane polling, heartbeats, CAS upload/GC, template builds | None | **Owns** |
| Outbound `MaboxMux` tunnels to `mabox-edge-proxy` | None | **Owns** (with Side-by-Side Drain) |

**Per-Sandbox Durable Reattach Descriptor (`<state_dir>/sandboxes/<sandbox_id>/shim-state.json`)**:
Atomically written (`write + fsync + rename`) by `mabox-vm-shim`:
- `shim_protocol_version`, `shim_pid`, `firecracker_pid`, `shim_sock_path`
- `tenant`, `sandbox_id`, `generation`, `fence_token`, `state` (`Running` | `Paused`)
- `runtime_compat: RuntimeCompatFingerprint`, `base_layer`, `writable_rootfs`, `last_checkpoint`
- `spec`, `policy` (redacted — contains only `mabox_secret_*` placeholders, never plaintext secrets), `attached_writable_volumes`

**Zero-Drop Handover Protocol (0 ms VM Pause + 0 Dropped Streams)**:
1. New `mabox-node-agent` (`v_new`) starts alongside old `mabox-node-agent` (`v_old`) via:
   - **Serverless GCE / Bare-metal**: `mabox-vm-shim` runs in an independent cgroup scope (`systemd-run --scope` / `setsid`, `KillMode=process` on `mabox-node-agent.service`); `v_old` transitions to `StreamDrain` mode on `SIGUSR2` / handover RPC while `v_new` starts.
   - **Kubernetes DaemonSet**: Optional thin, immutable PID-1 `mabox-node-supervisor` inside the Pod executes in-Pod `v_old -> v_new` agent binary handover (pulled & SHA-256 verified from CAS/artifact store) **inside the same Pod cgroup** so `containerd` never kills `mabox-vm-shim` children! (Full Pod image/kernel/Firecracker upgrades use Track B below.)
2. `v_old` stops polling `/v1/node/poll`, finishes short in-flight lifecycle commands (grace window `10s`), closes idle `MaboxMux` tunnels, and **stays alive purely as a passive byte-pipe for any remaining open WebSocket/PTY/noVNC streams** until they naturally close or hit `MABOX_AGENT_STREAM_DRAIN_TIMEOUT_SECS`.
3. `v_new` scans `<state_dir>/sandboxes/*/shim-state.json`, connects to each `shim.sock`, executes `ShimRequest::Handshake { expected_generation, expected_fence_token }`, verifies liveness (`firecracker_pid` alive + UFFD/proxy healthy), rebuilds its 64-shard `FirecrackerRuntime` map and `WorkerIngressRegistry`, opens fresh `MaboxMux` tunnels to `mabox-edge-proxy`, and sends `POST /v1/node/poll` with:
   ```json
   {
     "restarted": true,
     "reattach_mode": "verified_shims",
     "reattached_sandboxes": [
       { "tenant": "acme", "sandbox": "sb-1", "generation": 4, "fence_token": 7, "observed": "Running" }
     ]
   }
   ```
4. **Control-Plane Selective Reattach Reconciliation (`reconcile_node_reattach`)**:
   - Any sandbox assigned to `node_id` whose `(generation, fence_token)` matches `reattached_sandboxes` **remains `Running` with zero state disruption and zero generation bump**.
   - Any sandbox missing from `reattached_sandboxes` (e.g., genuinely crashed during an unplanned host failure) still **fails closed** cleanly, preserving ADR-004's safety guarantee.

#### 3.3 Track B — Immutable Surge-and-Drain (Firecracker, Kernel, Shim, Host OS & Full K8s Pod Upgrades)

Whenever a release changes `firecracker`, `vmlinux`, `mabox-vm-shim`, container base image,
or host OS (or whenever `strategy: blue_green` / `canary_waves` is chosen), `mabox`
executes **Control-Plane-Coordinated Immutable Surge-and-Drain**:

1. **Surge**: Provision `v_new` capacity first (`max_surge` workers in the same `pool`) before touching any `v_old` worker.
   - **Serverless GCE**: `mabox-autoscaler` calls GCE `instances/bulkInsert` with the `v_new` pre-baked image / `ReleaseManifest` URL. Warm seed nodes (`min_nodes >= 1`) surge `1 -> 2`, verify health, drain `v_old`, then terminate `v_old` (`2 -> 1`).
   - **Kubernetes / GKE**: `node-daemonset.yaml` enforces `updateStrategy.type: OnDelete`. Either surge via a `v_new` NodePool (GKE/Karpenter) or roll wave-by-wave across existing KVM nodes using pool headroom.
2. **Cordon**: `mabox-control` transitions wave `v_old` nodes to `Cordoned`. All new `create`, `restore`, `fork`, and `template_build` dispatches route exclusively to `v_new` (or non-cordoned) nodes.
3. **Coordinated Drain (`Active -> Draining`)**:
   - Control plane runs the generalized atomic `(generation, fence_token)` migration pipeline (extending existing `rebalance` / `defrag`) targeting compatible `v_new` nodes:
     - **Idle sandboxes** (no in-flight `exec`, not in `active_ingress_sandboxes`): immediately `Pause (commit durable CAS checkpoint + sync volumes) -> Reassign to v_new -> Restore (lazy chunked UFFD)` in bounded parallel batches. `mabox-edge-proxy` transparently follows the updated route with coalesced auto-resume.
     - **Busy / Streaming sandboxes**: strictly protected according to per-sandbox **`SandboxPolicy.disruption`**:
       - `MigrateWhenIdle` (default): wait for active `exec` / ingress stream to go idle, then migrate immediately; if `drain_deadline` is reached, emit guest vsock `DrainWarning` (`grace_ms`) before checkpoint-migrating.
       - `WaitUntilExpiry`: never forcefully pause during planned releases; hold `v_old` node until the sandbox stops, pauses, or hits its hard lease TTL (up to `rollout.max_drain_wait_ms`).
       - `ImmediateCheckpoint`: eligible for immediate checkpoint+migrate (ideal for stateless batch workers).
4. **Emergency Unplanned Preemption Fix (`SIGTERM` Spot/Host Loss)**:
   - Upgrade `drain_single_node()` (`crates/mabox-node/src/worker.rs`) so that on unexpected Spot preemption (`SIGTERM` while active sandboxes remain), after pausing each VM and committing its checkpoint to GCS/S3, the worker **synchronously posts `POST /v1/node/emergency-checkpoint`** (`tenant`, `sandbox`, `generation`, `fence_token`, `checkpoint_ref`, `runtime_compat`).
   - `mabox-control` atomically commits `observed = Paused`, releases the preempted node assignment, and marks the sandbox ready for instant auto-resume via `mabox-edge-proxy` or automatic restore onto a healthy peer worker.
5. **Retire (`Drained -> Retired`)**:
   - Only when `active_sandboxes == 0 && pending_ops == 0 && active_template_builds == 0` does `mabox-control` mark the node `Drained`.
   - **Serverless GCE**: `mabox-autoscaler` deletes the drained GCE instance immediately (bypassing idle cooldown).
   - **Kubernetes**: Native K8s rollout sync deletes only the `Drained` DaemonSet Pod (`OnDelete` recreates it on `v_new`) or notifies the cluster autoscaler/NodePool upgrade that the node is empty.

---

### Layer 4: Golden Snapshot & Template ABI Evolution Gate

Because `mabox` boots sandboxes in ~30-50ms from baked Golden Snapshots ([ADR-011](ADR-011-oci-template-builder.md)), upgrading `firecracker`, `vmlinux`, or `mabox-guest-agent`
must never cause a thundering herd of cold boots or snapshot load errors:

1. **Multi-Compat Golden Snapshots per Template**:
   Extend `TemplateRecord` with `golden_snapshots_by_compat: BTreeMap<String, GoldenSnapshotRef>`
   (preserving the legacy `golden_snapshot` field for backward compatibility).
2. **Pre-Cutover Automated Re-Bake Gate**:
   When a rollout introduces a new `compat_class_id`:
   - Once the Canary `v_new` worker(s) pass registration and health checks, the rollout
     controller automatically enqueues background Golden Snapshot re-bakes for all active
     `Ready` templates (and configured `ProfileCatalog` golden profiles) pinned to the
     canary `v_new` cohort — **without mutating or invalidating `v_old` snapshots**.
   - Synthetic canary verification runs an end-to-end smoke suite on the `v_new` canary:
     - Fresh create + `exec` + `fs` + `pty` + `preview` + `pause` + `restore` + `fork`
     - **Cross-version restore test**: restore a `v_old`-produced checkpoint on `v_new` (via
       retained slot) to verify historical paused sandboxes remain resumable.
   - Only when all required Golden Snapshots are baked and synthetic checks pass can the
     rollout exit `CanaryBake` and advance to `Wave 1`.

---

### Layer 5: Native Control-Plane Rollout Controller, SLO Gates & Instant Rollback

Rollout orchestration lives natively inside `mabox-control` (persisted across PostgreSQL 17,
SQLite, LSM, and File/Memory via `ControlRepository`), ensuring 100% behavioral parity in
Serverless, Kubernetes, and local `mabox dev` TCK tests.

#### 5.1 Durable Data Model & HTTP API

New tables / keyspaces across all `ControlRepository` backends:
- `mabox_releases` (`release_id`, `created_unix_ms`, `payload` JSONB/MsgPack)
- `mabox_rollouts` (`rollout_id`, `pool`, `status`, `from_release_id`, `target_release_id`, `updated_unix_ms`, `payload`)
- `mabox_schema_migrations` (`version`, `name`, `checksum`, `phase`, `applied_unix_ms`, `release_id`)

Native Admin HTTP API (RBAC `admin` role only, audited in `mabox_audit_events`):
- `GET /v1/version` — build, release, schema, protocol range, and draining state.
- `POST /v1/releases`, `GET /v1/releases`, `GET /v1/releases/{release_id}`
- `POST /v1/rollouts` — start rollout for a `pool` with `target_release_id`, `strategy` (`in_place_reattach` | `surge_and_drain` | `auto`), wave plan (`[canary(1), 25%, 50%, 100%]`), `bake_window_secs`, `slo_guardrails`, and `auto_promote` / `auto_rollback`.
- `GET /v1/rollouts`, `GET /v1/rollouts/{rollout_id}` — live per-plane & per-wave progress + real-time SLO telemetry.
- `POST /v1/rollouts/{rollout_id}/promote` | `/pause` | `/resume` | `/rollback`
- `POST /v1/nodes/{node_id}/cordon` | `/uncordon` | `/drain`

Native CLI (`mabox-cli`):
- `mabox release register|ls|inspect`
- `mabox rollout start|status|promote|pause|rollback`
- `mabox node cordon|uncordon|drain`

#### 5.2 Deterministic Multi-Plane Rollout Order

Every rollout enforces a strict dependency DAG so skewed planes never break one another:

```text
1. SchemaExpand    (Additive DB migrations; N & N+1 both valid)
2. ControlPlane    (Rolling/Traffic-split deploy with /readyz=503 graceful drain)
3. EdgePlane       (Active-Active >=2 replicas; deregister -> LB detach -> stream drain)
4. CanaryWorker    (1 worker / 5% surge -> synthetic smoke -> Golden Snapshot re-bake)
5. WorkerWaves     (Wave 1: 25% -> Wave 2: 50% -> Wave 3: 100% via Track A or Track B)
6. Finalize        (Update pool default release_id; mark rollout Succeeded)
   [Deferred N+2]  (SchemaContract removes obsolete columns after N is retired)
```

#### 5.3 Built-In SLO Gate & Automatic Rollback

During every wave's bake window, the rollout reconciler computes cohort-scoped SLIs for
`v_new` vs `v_old` directly from durable `mabox_operations`, `mabox_audit_events`, and
node/edge heartbeats (zero external Prometheus dependency required for safety, while still
exporting standard metrics):

| SLI Metric | Default Guardrail Threshold | Breach Action |
| --- | --- | --- |
| Sandbox `Start` / `Restore` failure rate (`v_new`) | `> 0.5%` (min sample `>= 20` ops) | Halt + Auto-Rollback |
| Guest `Exec` platform error rate (`v_new`) | `> 1.0%` | Halt + Auto-Rollback |
| Cold-start / Restore p99 latency regression | `> 1.5x` baseline (or absolute ceiling) | Pause Rollout (alert) |
| Unexpected worker restart / crash-loop count | `> 0` during canary bake | Immediate Auto-Rollback |
| Edge `5xx` rate on `v_new` replicas | `> 0.2%` | Immediate Auto-Rollback |
| Golden Snapshot re-bake failure | Any required template fails | Block promotion before Wave 1 |

**Instant Rollback Path (`< 10s` traffic restoration)**:
1. Flip pool `active_release_id` back to `from_release_id`.
2. Uncordon all healthy `v_old` nodes and `Cordon` all `v_new` nodes (new traffic returns to `v_old` on the very next scheduling decision).
3. Drain and terminate surged `v_new` canary/wave nodes once empty.
4. No DB down-migration is ever needed because Layer 1 guarantees `N` works unmodified on the `N+1` expanded schema.

---

### Layer 6: First-Class Deployment Adapters (Serverless + Kubernetes Parity)

#### 6.1 Serverless (`deploy/serverless`)

- **`cloud-run-control.yaml` & deploy pipeline**:
  - Pre-deploy Cloud Run Job runs `mabox-control-server migrate --apply`.
  - Deploy new revision with `--no-traffic`, run `/readyz` + `/v1/version` smoke check, shift traffic progressively (`10% -> 50% -> 100%`), with Cloud Run tuned drain timers (`MABOX_CONTROL_DRAIN_PRE_STOP_MS=1500`, `MABOX_CONTROL_DRAIN_TIMEOUT_MS=7000`).
- **GCE Workers (`mabox-autoscaler` + `bake-worker-image.sh` + `gce-worker-startup.sh`)**:
  - `mabox-autoscaler` reads the pool's active `RolloutRecord` from `mabox-control`: surges `v_new` GCE instances via `instances/bulkInsert` tagged with `mabox-release=<release_id>`, rotates warm seed nodes (`min_nodes` surge-before-delete), and terminates `Drained` `v_old` VMs immediately.
  - `gce-worker-startup.sh` installs `mabox-vm-shim`, configures `mabox-node-agent.service` with `KillMode=process`, verifies SHA-256 checksums against `ReleaseManifest`, and stages multi-slot `/opt/mabox/slots/<compat_class_id>/`.
  - `bake-worker-image.sh` stamps `release_id` and `compat_class_id` into baked GCE image labels/metadata.
- **Serverless Edge (`mabox-edge-proxy` systemd / MIG / Cloud Run VPC)**:
  - Runs `>= 2` Active-Active instances behind HTTPS LB with `/readyz` health checks, `TimeoutStopSec=180`, and `SIGTERM` two-phase drain.

#### 6.2 Kubernetes (`deploy/helm/mabox`)

- **`control-deployment.yaml`**:
  - `strategy.type: RollingUpdate` with `maxUnavailable: 0, maxSurge: 1`.
  - `terminationGracePeriodSeconds: 45` + `lifecycle.preStop` 5s sleep alongside `/readyz=503`.
  - Optional Helm `pre-upgrade` Job hook (`templates/migration-job.yaml`) running `mabox-control-server migrate --apply`.
- **`edge-deployment.yaml` + `edge-pdb.yaml` (New first-class templates)**:
  - `replicas >= 2`, `maxUnavailable: 0, maxSurge: 1`, `PodDisruptionBudget` (`minAvailable: 1`), `terminationGracePeriodSeconds: 180`, `/readyz` + `/healthz` probes.
- **`node-daemonset.yaml`**:
  - Explicit **`updateStrategy.type: OnDelete`** (never destructive `RollingUpdate`).
  - `terminationGracePeriodSeconds: 120`, multi-slot artifact loader copying `[current, previous]` slots, and optional thin PID-1 `mabox-node-supervisor` enabling Track A in-Pod agent hot-reattach without Pod termination.
  - Native K8s rollout sync mode (`mabox-control-server k8s-rollout-sync`, optional Deployment/Job enabled via `rolloutController.enabled: true`) watches `mabox_rollouts`, drives `cordon -> drain -> wait Drained`, and deletes only empty `Drained` node pods (or coordinates with surge NodePools) so `OnDelete` cleanly upgrades one wave at a time.

---

## Phased Implementation Plan

Every phase is independently shippable, tested across all `ControlRepository` backends
(`repository_tck`), validated by `scripts/ci.sh all` and `scripts/ci.sh helm`, and keeps
`#![forbid(unsafe_code)]`.

### Phase 1: Graceful Shutdown, Versioned Migrations & Protocol/Compat Foundations
- **Crates**: `mabox-control`, `mabox-proxy`, `mabox-protocol`, `mabox-firecracker`, `mabox-storage`
- **Deliverables**:
  - `mabox-control-server`: `SIGTERM`/`SIGINT` two-phase drain, `/readyz` `503 Draining`, lease release, long-poll wakeup, `GET /v1/version`, `X-Mabox-*` headers.
  - `mabox-edge-proxy`: `SIGTERM`/`SIGINT` handler, `/readyz` `503` vs `/healthz` `200`, `DELETE /v1/edge/{id}`, active stream counter + graceful drain timeout.
  - Versioned Expand-Contract migration ledger (`mabox_schema_migrations`) in PG17 and SQLite + `mabox-control-server migrate --check|--apply`.
  - `mabox-protocol` + `edge_agent.rs`: `[min..=max]` protocol version range negotiation.
  - `mabox-firecracker`: `cpu_template` on `MachineConfig` + `GET /version` probe.
  - `mabox-storage`: `RuntimeCompatFingerprint` on `CheckpointManifest` + multi-slot artifact loader helper.
- **Exit Criteria**: Integration tests proving 0 dropped requests on Control/Edge `SIGTERM`, N/N+1 schema upgrade + downgrade smoke test, and compat-fingerprint roundtrip.

### Phase 2: Native Node Lifecycle FSM, Coordinated Drain & Emergency Preemption Fix
- **Crates**: `mabox-control`, `mabox-node`, `mabox-cli`
- **Deliverables**:
  - `PersistedNode` extended with `release_id`, `agent_version`, `supported_compat_classes`, `lifecycle_state`, `drain_reason`, `drain_deadline_unix_ms`, `reattach_capable` across PG17, SQLite, LSM, and File/Memory.
  - Scheduler enforces `Active` state + `compat_class_id` matching on `assign`, `restore`, `rebalance`, `defrag`, and `template_build`.
  - `POST /v1/nodes/{node_id}/cordon|uncordon|drain` + `SandboxPolicy.disruption` (`MigrateWhenIdle`, `WaitUntilExpiry`, `ImmediateCheckpoint`) + generalized control-plane drain migration loop.
  - `POST /v1/node/emergency-checkpoint` wired into `worker.rs` `drain_single_node()` so unexpected Spot preemptions durably commit checkpoints and preserve auto-resume.
  - `mabox node cordon|uncordon|drain` CLI commands.
- **Exit Criteria**: TCK tests across all 4 repository backends proving zero-downtime drain migration, busy/ingress sandbox protection, incompat-node rejection, and emergency preemption checkpoint recovery.

### Phase 3: Per-Sandbox `mabox-vm-shim` & Zero-Pause Agent Reattach (Track A)
- **Crates**: new `crates/mabox-vm-shim`, `mabox-node`, `mabox-control`, `mabox-proxy`
- **Deliverables**:
  - `mabox-vm-shim` binary hosting per-sandbox `FirecrackerSession`, `UffdServerHandle`, and `ProxyServerHandle` over local UDS (`shim.sock`) + atomic `shim-state.json` (secrets RAM-only).
  - `FirecrackerRuntime` shim backend + discovery/reattach on startup verifying `(sandbox_id, generation, fence_token)`.
  - Side-by-Side Stream Drain for `mabox-node-agent` handover (old agent drains remaining open `MaboxMux` WS/PTY/noVNC streams while new agent takes over shims, control polling, and fresh tunnels).
  - `ControlRepository::reconcile_node_reattach` preserving verified running sandboxes while still failing closed on unverified/crashed ones.
  - Thin `mabox-node-supervisor` wrapper supporting Track A in-Pod agent hot-handover on Kubernetes.
- **Exit Criteria**: Linux/KVM integration test upgrading `mabox-node-agent` while a Firecracker VM runs continuous `exec`, active lazy UFFD faults, egress proxy traffic, and a live WebSocket/PTY session with **0 ms VM pause and 0 dropped connections**.

### Phase 4: Native Release Registry, Rollout Controller, Golden Re-Bake & SLO Gates
- **Crates**: `mabox-control`, `mabox-node`, `mabox-cli`, `sdk/ts`
- **Deliverables**:
  - `ReleaseManifest` + `RolloutRecord` persisted across all `ControlRepository` backends (`/v1/releases`, `/v1/rollouts`, `/promote`, `/pause`, `/resume`, `/rollback`).
  - `TemplateRecord::golden_snapshots_by_compat` + automatic canary Golden Snapshot re-bake & synthetic smoke gate before Wave 1 promotion.
  - Embedded SLO Gate evaluator (operation failure rates, p99 regressions, unexpected restarts, edge 5xx) with automatic freeze & instant `<10s` traffic rollback.
  - `mabox release` & `mabox rollout` CLI subcommands.
- **Exit Criteria**: End-to-end simulated multi-node rollout TCK test covering canary → wave 1 → wave 2 → finalize AND fault-injected canary triggering automatic SLO rollback with zero impact to `v_old` traffic.

### Phase 5: Serverless (Cloud Run + GCE) & Kubernetes (Helm / GKE) Full Adapter Parity
- **Paths**: `crates/mabox-control/src/autoscaler.rs`, `deploy/serverless/*`, `deploy/helm/mabox/*`
- **Deliverables**:
  - Release-aware `mabox-autoscaler`: surge `v_new` GCE workers via `bulkInsert`, warm seed (`min_nodes`) surge-before-delete rotation, immediate termination of `Drained` `v_old` instances.
  - `gce-worker-startup.sh` & `bake-worker-image.sh`: SHA-256 `ReleaseManifest` verification, multi-slot `/opt/mabox/slots/`, `mabox-vm-shim` detached cgroup scope + `KillMode=process`.
  - `deploy/helm/mabox`: `control-deployment.yaml` (`maxUnavailable: 0`, `preStop`, `migration-job.yaml` pre-upgrade hook), new `edge-deployment.yaml` + `edge-pdb.yaml`, `node-daemonset.yaml` (`updateStrategy: OnDelete` + multi-slot loader + optional `mabox-node-supervisor`), and native `k8s-rollout-sync` controller.
- **Exit Criteria**: `scripts/ci.sh helm` + kubeconform pass; Cloud Run + GCE dry-run/staging rollout rehearsal and GKE E2E upgrade test both complete with 0 dropped requests and 0 failed sandboxes.

### Phase 6: Chaos & Release-Rehearsal Verification Gate (CI)
- **Paths**: `crates/mabox-node/tests/`, `scripts/`
- **Deliverables**:
  - Automated release-upgrade chaos test lane exercising concurrent sandbox creates, streaming `exec`, active PTY/WS preview sessions, historical snapshot restores, and Spot preemptions across simultaneous Control, Edge, and Worker rollouts plus forced rollback.
  - Documented runbooks in [docs/deployment.md](../deployment.md) and [docs/control-server.md](../control-server.md).

## Consequences

- **Positive**:
  - Production SLA becomes an architectural invariant enforced by code and CI from Day 1, rather than operator tribal knowledge.
  - Both Serverless (Cloud Run + GCE) and Kubernetes (Helm / GKE) share the exact same native control-plane rollout state machine, compatibility matrix, and zero-drop drain semantics.
  - Agent releases achieve 0 ms VM pause via `mabox-vm-shim`, while VMM/kernel/OS releases achieve zero-casualty upgrades via Surge-and-Drain + multi-slot snapshot compatibility.
  - Instant rollback is structurally safe because Expand-Contract guarantees `N` remains compatible with `N+1` storage schemas.
- **Trade-offs**:
  - Introducing `mabox-vm-shim` adds a small per-sandbox process overhead (~2-4 MiB RSS per microVM) and a local UDS boundary to maintain; this overhead is negligible relative to microVM memory (256 MiB - 8 GiB) and unlocks true zero-pause hot upgrades.
  - Enforcing `N / N+1` Expand-Contract schema migrations requires discipline on every future PR (automated via a CI schema-compatibility check in Phase 1).
  - Multi-slot artifact retention (`[current, previous]`) uses modest additional disk space on workers (~100 MiB) in exchange for seamless cross-release snapshot restores.

## Rejected Alternatives

1. **Relying on Kubernetes `DaemonSet RollingUpdate` / Argo Rollouts / CRDs**:
   Rejected because it breaks `mabox`'s K8s-optional serverless architecture (ADR-003), cannot inspect in-flight guest `exec` / `active_ingress_sandboxes` / Firecracker snapshot compatibility, and kills running microVM cgroups on pod eviction.
2. **Passing `userfaultfd` and TCP socket FDs via `SCM_RIGHTS` directly between old and new `mabox-node-agent` processes**:
   Rejected because low-level FD passing + `rustls` TLS session state serialization across processes violates `#![forbid(unsafe_code)]`, is fragile across Rust/rustls versions, and still risks stalls during page faults. Decoupling live dataplane handles into `mabox-vm-shim` + Side-by-Side Stream Drain achieves the same 0ms-pause UX with 100% safe Rust and far lower failure modes.
3. **Forcing Cold Reboots of Paused Sandboxes on Firecracker/Kernel Upgrades**:
   Rejected because long-lived AI agents and paused developer workspaces lose in-memory state on cold reboot, violating the core resumable-sandbox product contract (RFC-0001).
