# ADR-017: TLA+ Formal Verification & Implicit State Machine Hardening

- **Status**: Accepted & Implemented
- **Date**: 2026-12-05
- **Prerequisites**: [ADR-001](ADR-001-sandbox-runtime-architecture.md), [ADR-012](ADR-012-native-release-and-sla-architecture.md), [ADR-014](ADR-014-abstract-isolation-tiers-and-serverless-services.md), [ADR-015](ADR-015-host-managed-vfs.md)

## Context

As `mabox` evolved across 16 workspace crates (control plane with 4 storage backends, sharded multi-tier node runtime, Track A VM-shim & supervisor, host-managed VFS, ublk/UFFD lazy memory, active-active reverse-tunnel edge proxy, isolated agent workspaces, and pure-Rust OCI builder), critical correctness and security invariants increasingly depended on **implicit state machines** spread across boolean flags, optional fields, multi-step lock-drop boundaries, in-memory caches, and cross-process wire protocols.

Unit tests alone do not exhaustively explore concurrent command interleavings, delayed wire replays, future cancellations, or adversarial cross-tenant action sequences.

## Decision

1. **Formalize every critical explicit and implicit state machine in TLA+ (`formal/tla/`)** using Leslie Lamport's TLA+ specification language and the official **TLC** model checker.
2. **Require paired Buggy vs. Fixed verification** via [verify-tla.sh](../../scripts/verify-tla.sh):
   - Every TLA+ module captures both the pre-fix transitions (`Buggy = TRUE`) — proving TLC reproduces the concrete counterexample — and the hardened invariants (`Buggy = FALSE`) — proving zero invariant, liveness, or deadlock violations across the complete reachable state graph.
3. **Include explicit Multi-Tenant Non-Interference (`MultiTenantIsolation.tla`)** modeling an adversarial tenant `tB` attempting cross-tenant hijack, clock DoS, token replay, audit spoofing, L1 container placement bleed, GPU double-allocation, and node-local artifact path collisions against tenant `tA`.

## Verified State Machine Domains

| Domain | Formal Model | Core Hardened Invariants |
|---|---|---|
| Sandbox Lifecycle & Fencing | [SandboxLifecycleFencing.tla](../../formal/tla/SandboxLifecycleFencing.tla) | Single active owner (no split-brain), strict `SandboxState::can_transition_to` (forbidding `Paused -> Dormant`, `Stopped -> *`, allowing `Failed -> Stopping/Stopped` cleanup), monotonic worker fences retained across `Destroy`, Dormant `L0` upper flush before clear, `evicted_paused` disjointness, no `Failed -> Succeeded` exec resurrection, volume cleanup on node restart/expiry, no RW volume cloning on fork. |
| Checkpoints, CAS GC & Volumes | [CheckpointVolumeGC.tla](../../formal/tla/CheckpointVolumeGC.tla) | Multi-compat `golden_snapshots_by_compat` pin safety, monotonic `Durable` remote state, `status == Deleting` guard on delete events, exact `LocalOnly` target node cleanup, single-unpin WAL ownership, `ManifestNotFound` never reported `Durable`, `has_remote()` + local-only protection in cache eviction, monotonic volume `storage_digest` under `FOR UPDATE` locking. |
| Rollouts, K8s Sync & Autoscaler | [RolloutAutoscalerNodeDrain.tla](../../formal/tla/RolloutAutoscalerNodeDrain.tla) | Cumulative wave drain budgets (`target_percent` minus already draining/drained), K8s sync status gating, post-rollback uncordon of `Drained` `v_old` nodes, `Stopping`/`Dormant`/unbacked-`Paused` protection before node deletion, autoscaler lease clearing & shutdown `idle_since_ms` preservation, stuck booting VM timeout reaping. |
| Serverless Services | [ServerlessServiceControl.tla](../../formal/tla/ServerlessServiceControl.tla) | `(tenant, sandbox_id)` replica scoping, server-authoritative clock in `scale-demand`, single-flight reconcile serialization, `DELETE` sandbox cleanup, `Paused`/`Stopped` health demotion, CAS `hard_concurrency`, fail-closed Edge `auth_mode`. |
| Host-Managed VFS | [VfsSyncFencePipeline.tla](../../formal/tla/VfsSyncFencePipeline.tla) | Safe post-`fsync` write handling, serialized `WriteThrough` MPU finalize, sequence-checked `BarrierSync::flush` (preserving concurrent v2 writes & checking fence per op), `fenced_out` enforcement on `unlink`/`rename`/`mkdir`/`rmdir`, monotonic `update_fence_token`, prefix-scoped `TenantReadCache` authorization, accurate S3 MPU/`copy_object` `size_bytes`. |
| Reverse Tunnel & Edge Proxy | [ProxyTunnelResumeDrain.tla](../../formal/tla/ProxyTunnelResumeDrain.tla) | Pre-dial stream registration/cancellation for `FRAME_RST`, Drop-guarded `open_raw_stream` and `coalesce_auto_resume`, `select!`-cancellable inbound write pump, pinned/enabled `drain_notify` wakeup, heartbeat cancellation before `DELETE /v1/edge`, strict `claims.tenant` and `DormantLocal` fence validation, exact `Content-Length` framing. |
| Ublk Leases & UFFD Faults | [UblkLeaseAndUffdFaults.tla](../../formal/tla/UblkLeaseAndUffdFaults.tla) | Per-graph single-flight serialization for `acquire`/teardown/CAS pins, idempotent `LinuxUblkBackend::stopped` guard preventing recycled `dev_id` kills, hash-disambiguated CoW overlay paths, non-silent UFFD fault recovery/abort, partial `EEXIST` `arg.copy` bitmap accounting. |
| VM-Shim, Guest VFS & Apple VZ | [ShimSupervisorAndGuestVfsBridge.tla](../../formal/tla/ShimSupervisorAndGuestVfsBridge.tla) | Safe Track A port handover without killing draining PID-1 pods, `mabox-vm-shim` exit on `Destroy`, cleared `firecracker_pid` on reap, non-blocking `GuestVfsBridge::QuiesceReq` drain + `-EIO` reply on vsock send failure, Apple VZ slot preservation & resume-on-save-failure. |
| Workspaces & OCI Security | [WorkspacePatchAndSync.tla](../../formal/tla/WorkspacePatchAndSync.tla) | Exact hunk-line-counted `validate_patch` blocking unified-header `hide_paths` bypasses, synchronized `base_commit`/`guest_base_commit` on `wt sync`, `host-delta.patch` preserved outside `stage_dir`, clean merge rollback on `VerifyFailed`/`Conflict`, OCI absolute-symlink/whiteout containment & pinned `@sha256` manifest verification. |
| Persistence Transactions | [StorageLsmIdemTransaction.tla](../../formal/tla/StorageLsmIdemTransaction.tla) | RAII `IdemGuard` eliminating `LsmStore::IdemSlot` livelock, memory rollback on failed group-commit, single-transaction PostgreSQL `op_fork_from_checkpoint_with_options`, logged `mabox_nodes`/`mabox_edges` tables surviving DB crash, fixed `insert_order` audit column on PG API key ops. |
| Multi-Tenant Non-Interference | [MultiTenantIsolation.tla](../../formal/tla/MultiTenantIsolation.tla) | Unified non-interference proofs across Services, Edge Tokens, Cross-Tenant Fork, Handoff Status, Audit Events, L1 `trusted_tenant_scope`, Shared Global GPU/Core Allocators, and Tenant-Scoped Node Templates/Volumes. |

## Consequences

- **Positive**: High-severity concurrency races, silent data-loss transitions, deadlocks, and cross-tenant privilege escalations are mathematically caught and permanently regression-tested in both TLA+ and Rust unit/integration tests.
- **Trade-offs**: Modifying core lifecycle, storage, VFS, proxy, or scheduling state transitions now requires keeping the corresponding `.tla` model synchronized and passing `scripts/verify-tla.sh`.
- **Follow-up Architecture**: See [ADR-018: Formal-Verification-Driven Design (FVDD), Pure Sans-I/O Core & 6-Slot Pareto Verification Matrix](ADR-018-fvdd-sans-io-core-and-verification-matrix.md) for the pure functional `mabox-core::fsm` kernel, structural purity gate (`scripts/check_fvdd.py`), built-in exhaustive BFS checker, 4-backend differential oracle, and async cancel-safety harnesses.
