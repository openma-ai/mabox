# ADR-013 Production fast path: zero-config defaults, unified async snapshot upload, network slot pool, and template golden snapshots

## Status

Accepted for implementation before the next production bare-metal benchmark cycle.

## Context

The `2026-12-04` full-production bare-metal benchmark on AWS `c7i.metal-24xl` (all 7 production switches ON: PostgreSQL 17 `normalized` schema, CN-bound `rustls` mTLS + Bearer token, `MABOX_TAP_NETWORKING=true` + `nftables` anti-SSRF, 85%/75% memory guardrails, real AWS S3 via VPC Gateway Endpoint, multi-node private VPC, and zero-DB `mabox-edge-proxy`) established that Mabox beats E2B 7–0 across all ComputeSDK suites at 37% lower cost (`$0.084/hr` on AWS `us-east-1` 1-Yr Reserved @70% utilization), achieves `1.22 ms` in-VPC Exec RTT, `101 ms` local resume, `405 ms` cold S3 UFFD restore, `7.77×` 8-core CPU scaling, and `7/7` DAX completion (`73.0 s`).

At the same time, comparing against live 38–43 provider leaderboards (`computesdk.com` and `starslingdev/hpc-sandbox-benchmarks`) and auditing production Firecracker orchestration source code (`e2b-dev/infra` `main`) exposed four concrete engineering bottlenecks in Mabox's default production path:

1. **Non-Pareto out-of-the-box defaults**: `MABOX_CONTROL_LONG_POLL_MS` defaulted to `0` (causing a 500 ms polling sleep on every control-plane operation), and `shards`, `concurrency`, and CAS cache capacities required manual tuning per host size.
2. **Synchronous object-store upload blocking `pause` and `snapshot`**: `LayerStore::commit_checkpoint` (`crates/mabox-storage/src/lib.rs:5497-5667`) synchronously ran `build_memory_chunk_index_unlocked` (~1.0 s) and `remote.publish_checkpoint` (~1.3 s) before returning, inflating 2 GiB pause latency to `2,952 ms` even though local immutable CAS persistence completed in `~250–400 ms`.
3. **Per-sandbox `ip` + `nft` subprocess contention**: `apply_linux_tap_and_nftables` (`crates/mabox-node/src/tap_network.rs:993-1039`) spawned 4 subprocesses (`ip tuntap add`, `ip addr add`, `ip link set`, `nft -f -`) on every create/resume/fork and tore them down on every destroy, serializing concurrent launches on Linux's global `rtnl_mutex` and netfilter transaction locks, while also requiring an in-guest `eth0` IP rebind after snapshot restore/fork.
4. **Cold Linux kernel boot instead of template golden snapshots**: Mabox already implements `bake_golden_snapshot` (`crates/mabox-node/src/lib.rs:1924-2003`), yet default sandbox creation booted Linux 6.1 from scratch (`272 ms` native / `507 ms` ComputeSDK `node -v`, `941 ms` at 25× burst) rather than restoring a pre-baked template snapshot, and the bare Debian base image spent `22.1 s` running `apt-get` for Node in DAX.

Every decision below is **strictly production architecture** (verified against live multi-tenant Firecracker deployments) and must be enabled by default for real users—never benchmark-only flags.

## Decision

Implement four orthogonal, production-safe upgrades in order:

---

### 1. Zero-Config Pareto Defaults & Semantic Host Presets

Follow the strict separation between **Pareto-dominated parameters** (always auto-derived with zero user config) and **true Pareto frontier trade-offs** (exposed as named presets).

- **Zero-config auto-derived defaults (always ON)**:
  - `MABOX_CONTROL_LONG_POLL_MS`: default **`25000`** (was `0`). Never sleep 500 ms waiting for control commands.
  - `MABOX_NODE_SHARDS`: auto-derive from host `nproc`: `(nproc / 6).clamp(4, 32)`.
  - `MABOX_NODE_CONCURRENCY`: auto-derive from host `nproc`: `(nproc / 2).clamp(8, 64)`.
  - CAS cache tiers (`hot_cache_capacity_bytes`, `warm_cache_capacity_bytes`): auto-derive from available storage mount capacity (e.g., hot = `min(25% avail, 32 GiB)`, warm = `min(50% avail, 96 GiB)` with sane floor for small test disks), replacing hardcoded `512 MiB` / `8 GiB` caps.
  - Default `mabox-edge-proxy` routing for data-plane `exec` / `fs` / `pty` operations whenever an edge tunnel is registered.
- **Semantic host presets (`MABOX_HOST_PRESET`) for genuine frontier trade-offs**:
  - `balanced` (default): `overcommit_cpu=1.5`, `overcommit_mem=1.25`, `max_host_mem_pct=85`, `balloon_reclaim_pct=75`, `pin_physical_cores=false`.
  - `agent-density`: `overcommit_cpu=2.0`, `overcommit_mem=2.0`, `max_host_mem_pct=85`, `balloon_reclaim_pct=75`, `prefer_uffd=true`.
  - `ci-dedicated`: `overcommit_cpu=1.0`, `overcommit_mem=1.0`, `pin_physical_cores=true` (`smt=false`, `tpc=1`), `huge_pages=2M`.
  - Explicit environment variables continue to override preset values for operators who need manual tuning.

---

### 2. Unified Snapshot Pipeline with Background Async Remote Writeback

`pause` and `snapshot` share **one single snapshot engine** (no artificial dual durability concepts forced on ordinary users). Verified directly against `e2b-dev/infra` (`packages/orchestrator/pkg/server/sandboxes.go`, `pauseWith` L2015–L2043 and `uploadSnapshotAsync` L3194–L3234).

#### Two-Phase Execution Flow

1. **Synchronous Local Commit (`~200–400 ms` target)**:
   - Freeze Firecracker VM (`PUT /snapshot/create`) and stop/reap old VM process asynchronously once snapshot files are closed.
   - Commit `writable_delta`, `vm_state`, and raw `memory` file into local immutable CAS (`LayerStore::commit_checkpoint_local`).
   - Atomically write local `CheckpointManifest` + durable write-ahead queue entry `state/pending_remote_uploads/<sandbox>_<checkpoint>.json`.
   - Pin all referenced local blob digests in `LayerStore` (`pinned_digests`) so cache eviction (`W-TinyLFU` / LRU) cannot evict them while remote upload is pending.
   - Return immediately to the caller; control-plane `CheckpointRecord` records `remote_state = Uploading { owner_node_id }`.
2. **Background Remote Publication (`~1–2 s`, transparent to caller)**:
   - Bounded background worker pool (`max_inflight = 4`, configurable) reads the immutable local CAS files without blocking local resumes/forks.
   - Runs `build_memory_chunk_index_unlocked` (zstd chunking) + `remote.publish_checkpoint(&manifest, &blobs)` with exponential backoff retry (`upload_retry`).
   - On success: atomically updates local manifest with `memory_chunk_index`, removes the WAL file, unpins local blobs, enforces hot-cache watermark, and emits `NodeEvent::CheckpointDurable { sandbox_id, checkpoint_id }` so PostgreSQL flips `remote_state = Durable`.

#### Production Safety & Failure-Domain Contract

| Failure / Race Scenario | Guarantee | Mechanism |
| :--- | :--- | :--- |
| Same-node `resume` or `fork` during upload | **Zero wait, zero race** | Local CAS blobs are immutable & pinned; concurrent read by Firecracker (`file_map_private`) and background zstd uploader is lock-free. |
| Cross-node `resume` or `fork` during upload | **Zero 404** | Control-plane scheduler hard-prefers `owner_node_id` while `remote_state == Uploading`; if `owner_node_id` is full/unavailable, awaits `CheckpointDurable` transition (or future peer-node chunk pull) before dispatching to another node. |
| Cache pressure during upload | **Zero premature eviction** | `enforce_cache_capacity` skips all `pinned_digests` until upload succeeds or checkpoint is deleted. |
| Disk exhaustion under sustained pause burst | **Bounded backpressure** | Pre-pause disk admission reserves estimated snapshot bytes (`max_pending_upload_bytes = 25%` free space); exceeding watermark applies backpressure (waits for an in-flight upload slot) instead of filling disk. |
| Graceful shutdown / deploy / scale-in / Spot 120s notice | **Zero data loss** | Node enters `draining`, stops accepting launches, and blocks shutdown on `wait_for_pending_uploads()` until all in-flight uploads reach `Durable`. |
| `mabox-node-agent` crash (`kill -9`, OOM) or host reboot (disk intact) | **Zero data loss** | Startup scans `state/pending_remote_uploads/*.json`, re-pins referenced local blobs, and resumes remote publication. |
| Sudden permanent physical disk destruction during 1–2 s upload window | **RPO ≈ 1–2 s** | Unavoidable physical boundary of async writeback (identical to E2B `uploadSnapshotAsync` and AWS EBS `CreateSnapshot`). Control plane marks orphaned `Uploading` checkpoints failed if `owner_node_id` is permanently lost. Internal callers (node drain, cross-region export, cold-restore tests) may await `wait_durable` barrier for strict 0-RPO. |

---

### 3. Pre-Allocated Network Slot Pool (`netns` + TAP + Single-Table `nftables`)

Modeled directly on `e2b-dev/infra` (`packages/orchestrator/pkg/sandbox/network/pool.go` & `v2/pool.go`) to eliminate per-launch subprocess forks and global kernel lock contention (`rtnl_mutex` / netfilter commit lock).

- **Dual-Tier Slot Pool**:
  - `new_slots_pool` (default target `32`, auto-scaled by `nproc`): background task pre-creates ready network slots so `acquire()` is an `O(1)` in-memory pop (`< 0.1 ms`, zero subprocesses on the hot path).
  - `reused_slots_pool` (default capacity `100`): destroyed sandboxes do not tear down kernel devices; slots enter a **`3 s` cooldown (`return_delay`)**, flush `conntrack` state, reset firewall rules to default deny-IMDS policy, and re-enter the reusable pool.
  - Bounded teardown workers (`4`) prevent teardown lock storms during node shutdown.
- **Per-Slot Linux `netns` with Fixed Guest IP**:
  - Each slot owns a dedicated Linux network namespace (`mbx_ns_<slot>`) containing the Firecracker TAP device configured with a **constant in-guest IP/gateway** (e.g., `169.254.0.21/30` ↔ `169.254.0.22/30`), bridged/NATed to a unique host-side `/30` or veth subnet.
  - **Eliminates guest `eth0` IP rebind** on snapshot resume and `1→N` RL fork: Firecracker restores straight into the pre-allocated slot's `netns` and network packets flow immediately with zero in-guest reconfiguration RTT.
- **Single Host `nftables` Table**:
  - Replace per-sandbox `nft -f -` table create/delete with a single host table mutated per slot (`add_slot` / `remove_slot` / custom CIDR rules only when non-default policy is requested), moving toward native netlink (`rtnetlink` / `nftnl`) where practical.

---

### 4. Template Golden Snapshot Boot & Standard Developer Base Image

**A Golden Snapshot IS the compiled runtime artifact of a Template** (identical to E2B and Blaxel — **no idle running VM warm pool**).

- **Why Template Golden Snapshots over a Warm VM Pool**:
  - **Zero idle RAM tax**: read-only template memory pages sit in disk/page cache and are shared copy-on-write across concurrent sandboxes.
  - **No pool exhaustion cliff under Burst**: 100 concurrent launches restore from the same immutable template graph without falling off a warm-pool cliff.
  - **Scales across arbitrary templates & shapes**: every registered template builds its own golden snapshot rather than multiplying idle VMs across `(template × vCPU × RAM)` combinations.
- **Lifecycle Wiring**:
  - Wire Mabox's existing `bake_golden_snapshot` (`crates/mabox-node/src/lib.rs:1924-2003`) into template publication (`mabox-control` `TemplateRecord` stores `golden_checkpoint_ref` + `runtime_compat` + `vcpu_count`/`memory_mib` shape).
  - On `create(template)`: when a matching `(template, vcpu, memory, virtualization_tier)` golden snapshot exists, node launch automatically takes the fast `restore_from_golden_snapshot` path combined with a pre-allocated `netns`+TAP slot (no Linux kernel boot, no guest `eth0` rebind).
  - When a requested shape differs from the baked template or virtualization tier does not match (`L0` vs `L1` KVM MSR compatibility), transparently fall back to cold kernel boot.
- **Standard Developer Base Image**:
  - Provide a default general-purpose developer template image with standard toolchain binaries pre-installed (`node`, `npm`, `git`, `curl`, `ca-certificates`, `tar`, `unzip`, `python3`, `sqlite3`, `build-essential`) — matching E2B/Daytona/Vercel standard coding-agent templates.
  - **Strict anti-gaming rule**: never pre-install benchmark repositories (`opencode`, `Better-Auth`, `Mastra`, `spotify-player`) or pre-populate project `node_modules`/Cargo registries inside the base image.

## Implementation Order & Crate Scope

Execute as clean, independently testable PRs (each passing `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, and full unit/oracle tests):

1. **PR A — Hygiene & Pending Work Closure**:
   - Merge updated `benchmarks/baselines/competitors.json`, `benchmarks/results/2026-12-04_aws_c7i-metal-24xl_prod.json`, `benchmarks/PROD_BENCHMARK_AUDIT_2026-12-04.md`, and this ADR.
   - Finish `perf/shared-cache-admission` (`mabox-proxy` `edge_proxy.rs` `ShardedAdmissionCache` wiring + tests) and land pending PR #43 & PR #44.
2. **PR B — Zero-Config Pareto Defaults & Host Presets**:
   - Files: `crates/mabox-node/src/bin/mabox-node-agent.rs`, `crates/mabox-node/src/lib.rs`, `crates/mabox-storage/src/lib.rs`.
   - Change `MABOX_CONTROL_LONG_POLL_MS` default to `25000`, auto-size `shards`/`concurrency`/CAS caches from host hardware, add `MABOX_HOST_PRESET={balanced,agent-density,ci-dedicated}`.
3. **PR C — Unified Async Remote Snapshot Writeback**:
   - Files: `crates/mabox-storage/src/lib.rs`, `crates/mabox-node/src/lib.rs`, `crates/mabox-node/src/worker.rs`, `crates/mabox-control/src/lib.rs`, `crates/mabox-control/src/normalized_ops.rs`.
   - Split `commit_checkpoint_local` / `publish_checkpoint_remote`, add `pinned_digests`, persistent `pending_remote_uploads` WAL + startup replay, disk-admission backpressure, graceful `drain` flush, and `CheckpointRecord.remote_state` scheduler affinity.
4. **PR D — Pre-Allocated Network Slot Pool (`netns` + TAP + Single-Table `nftables`)**:
   - Files: `crates/mabox-node/src/tap_network.rs`, `crates/mabox-node/src/lib.rs`.
   - Dual-tier slot pool (`32 new / 100 reused`), `3 s` return cooldown + `conntrack` reset, per-slot `netns` fixed guest IP, single host `nftables` table, startup orphan reclaim.
5. **PR E — Default Template Golden Snapshot Wiring + Standard Dev Base Image**:
   - Files: `crates/mabox-control/src/lib.rs`, `crates/mabox-node/src/lib.rs`, `crates/mabox-node/src/worker.rs`, `scripts/` image builder.
   - Automatic template golden-snapshot boot fast path with `runtime_compat` gating + clean fallback, and standard developer rootfs builder.

## Verification & Anti-Gaming Contract

- Every PR must include deterministic unit tests + `kernel_vmm_oracle` coverage (including crash-recovery WAL replay, eviction pin protection, cross-node `Uploading` scheduler routing, `netns` slot reuse isolation, and `L0`/`L1` compat mismatch fallback).
- After PRs A–E land on `main`, execute one complete local-NVMe bare-metal benchmark covering **all 4 primary public leaderboards** (`ComputeSDK` all 7 suites, `StarSling HPC`, `RunsOn CI`, `ForkRL` with RSS/PSS) using **zero benchmark-only flags**, reporting **one canonical single value per metric**.
