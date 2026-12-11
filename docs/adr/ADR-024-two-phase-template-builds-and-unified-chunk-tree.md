# ADR-024: Two-Phase Template/Build Protocol, Content-Addressed Build Tree & Unified Chunk Pool

- **Status**: Accepted (Phases 1–4 Implemented)
- **Date**: 2026-12-10
- **Issues**: `#206` (Master Tracker), `#97` (CI OCI `diff_ids` Prefix `Base ext4 + Derived DiskDeltaRef`), `#123` (Incremental `--base-template` CoW Fork), `#92` (Working-Set Prefetch), `#148` (Tier-2 Write-Back)
- **Related ADRs**: [ADR-011](ADR-011-oci-template-builder.md), [ADR-014](ADR-014-abstract-isolation-tiers-and-serverless-services.md), [ADR-018](ADR-018-fvdd-sans-io-core-and-verification-matrix.md), [ADR-019](ADR-019-memory-layer-compaction-pareto-frontier.md), [ADR-021](ADR-021-oss-bdp-adaptive-pack-and-generational-gc.md)

## 1. Context

`mabox` currently supports dynamic OCI-backed template builds ([ADR-011](ADR-011-oci-template-builder.md)) and explicit parent template CoW forks (`#123`), with sub-50 ms single-template cold starts powered by `GoldenSnapshot`, `WorkingSetProfile` (`#92`), `LazyCowRootfsDevice`, and `mabox-uffd`.

However, four structural gaps limit iterative build speed, zero-downtime publishing, and multi-image storage efficiency:

1. **Single-phase in-place overwrite**: Rebuilding an existing `template_id` via `POST /v1/templates` overwrites the live `Ready` `TemplateRecord` in place with `Pending` (clearing `rootfs_digest` and `golden_snapshot`). In-flight or failed rebuilds disrupt production launches, and there is no first-class build history, cancellation endpoint, or worker build-lease recovery.
2. **No build-result or step-level caching**: `TemplateRecord::cache_key` is computed and persisted but never queried to short-circuit builds. `run_build_steps_on_runtime` executes every step from scratch without intermediate disk checkpoints, and `mabox-oci` runs non-deterministic `mke2fs` on every cold L3 build (and re-packs full `rootfs.tar` + `rootfs.erofs` on every L1/L2 child template).
3. **Cumulative disk deltas on derived L3 templates**: `restore_disk_only_cold_boot` replays the parent's `writable_delta` into the child's active `cow.overlay`, so `export_dirty_extents` re-exports all ancestor dirty blocks on every generation instead of per-step incremental deltas.
4. **No native Dockerfile build frontend**: Complex multi-stage Dockerfiles cannot yet be built natively without external `docker build` + registry push.

## 2. Pareto Frontier Analysis (Zero-Regression Guarantee)

Following [AGENTS.md](../../AGENTS.md) §1, we deliberately **do not** introduce OverlayBD's C++ toolchain, **do not** abuse `mabox-vfs` (`MountKind::ObjectStore`) for random-write build caches, and **do not** replace L3 Firecracker's block-level CoW `ext4` rootfs with guest `overlayfs` (avoiding whole-file `copy-up` write amplification).

Instead, `mabox` builds bottom-up on its own storage primitives with a strictly verified, zero-compaction-risk Pareto architecture:

- **Logical First-Class Primitive**: Content-addressed **Unified Layer/Step CoW Tree** (`EmptyExt4(arch, standard_sparse_size, ^has_journal) -> OciLayer(diff_id_1) -> ... -> Run/Copy steps`), where every tree node emits an **immutable 4 KiB `DiskDeltaRef`** object (`1×` write amplification, eliminating 256 KiB metadata amplification and ext4 `jbd2` journal churn).
- **Two First-Class Runtime Materializations (Always Flat $O(1)$)**:
  - **L3 MicroVM (`Firecracker` / `Apple VZ`)**: Writable block-level CoW `ext4` (`1` read-only flat view `blobs[0..k]` or flattened `base_layer` + `1` writable 4 KiB `LazyCowRootfsDevice` overlay, zero guest `overlayfs` whole-file `copy-up`) paired with `WorkingSetProfile` contiguous hot-pack prefetch + `GoldenSnapshot` (memory + disk).
  - **L1 (`crun`) / L2 (`gVisor`)**: Read-only deterministic `EROFS` metadata image (file-level layout, unaffected by ext4 block-offset alignment) + writable overlay.
- **Simple, Crash-Safe Object-Level GC (Zero Pack Compaction Hazard)**:
  - Every layer/step `DiskDeltaRef` is an immutable content-addressed object. GC is strictly **object-level reference-counted Mark-Sweep** (never mutating historical indices and never compacting live shared packs out from under running Firecracker VMs, eliminating running-VM `404 / -EIO` hazards completely).
- **Explicit Pareto Trade-Offs (Consciously Accepted)**:
  - *Single narrow trade-off accepted*: Unrelated OS base images (e.g., `ubuntu` vs `debian`) installing the same packages directly into `/` do not deduplicate raw `ext4` blocks against each other (due to ext4 block-offset alignment). Large cross-OS read-only datasets/weights (e.g., Parquet lakes in `mabox duck`, ML weights) cleanly mount via host-managed `mabox-vfs` (`MountKind::ObjectStore` / `MountKind::OciImage`, file/object-level dedup with `FUSE_PASSTHROUGH` + Peer CAS), while L1/L2 can optionally use file-level EROFS chunking.
  - *What this buys in return*: 100% same-lineage OCI layer & build-step tree sharing (`debian -> python` and `debian -> node` share `debian`), `1×` 4 KiB block CoW (zero OverlayFS copy-up), flat $O(1)$ cold-start hot path (`WorkingSetProfile` + `GoldenSnapshot`), full POSIX `ext4` compatibility, and zero-compaction safe GC.
- **Zero Performance Regression**: Existing single-template hot paths (`GoldenSnapshot`, `WorkingSetProfile`, `LazyCowRootfsDevice`, `mabox-uffd`, CHBL `prewarm`) and legacy `POST /v1/templates` callers remain untouched and 100% backward compatible.

## 3. Phased Architecture

### Phase 1 — Two-Phase `Template` + `Build` Control-Plane Foundation (This ADR's Initial Landing)

1. **Decoupled Control-Plane Model**:
   - `TemplateRecord` becomes a stable logical pointer (`tenant`, `template_id`, `alias`, `active_build_id`, `active_version`, plus active `Ready` artifact fields). In-flight, failed, or cancelled builds **never overwrite** the live `active_build_id` or its artifacts.
   - `TemplateBuildRecord` represents one immutable build attempt with lifecycle:
     `Waiting -> Uploading (optional) -> Queued -> Building -> Publishing -> Ready | Failed | Cancelled`.
   - `BuildEngine` reserves two clean execution slots: `NativeSteps` (landed first) and `Buildkit` (future Phase 4 slot).
   - Worker lease monitoring tracks `assigned_node` + `lease_expires_at` (`build_epoch` monotonic fencing) so crashed/disconnected workers and abandoned `Waiting`/`Uploading` allocations converge cleanly to `Failed`/`Cancelled` and release parent/cache GC pins.
2. **Two-Phase HTTP API (100% Backward Compatible)**:
   - `POST /v1/templates/{id}/builds` — Phase 1: allocate a `Waiting` build (`202`), returning `build_id` without disturbing live `active_build_id`.
   - `POST /v1/templates/{id}/builds/{build_id}/start` — Phase 2: transition `Waiting|Uploading -> Queued` (with optional `wait_ms` long-poll).
   - `GET /v1/templates/{id}/builds` — list builds for a template.
   - `GET /v1/templates/{id}/builds/{build_id}[?wait_ms=...]` — inspect or long-poll a specific build.
   - `DELETE /v1/templates/{id}/builds/{build_id}` — cancel an active build (`409 Conflict` once `Publishing` begins so durable cutover completes atomically).
   - Legacy `POST /v1/templates[?wait_ms=...]` remains supported: internally creates a build job and enqueues it, while preserving existing `Ready` `TemplateRecord` artifacts until the new build commits `Ready` (zero-downtime blue-green pointer cutover).
3. **Formal Verification Gate (`ILVM` + Pure Sans-I/O FVDD)**:
   - Modeled in [formal/ilvm/template_build_lifecycle.ilvm](../../formal/ilvm/template_build_lifecycle.ilvm) (`INV-S27`, `INV-L14` in [formal/invariants.md](../../formal/invariants.md)) with 100% mutant kill score and zero `u64_bound_clipped` vacuity.
   - Implemented as pure Sans-I/O `TemplateBuildFsm` in [crates/mabox-core/src/fsm/template_build.rs](../../crates/mabox-core/src/fsm/template_build.rs) with exhaustive BFS verification and negative anti-vacuity tests.
   - Four core invariants proved:
     - `INV_ACTIVE_POINTER_ATOMIC`: `active_build_id` only advances after durable `Publishing -> Ready` completion; `Failed`/`Cancelled`/in-flight builds never corrupt or clear the live active build.
     - `INV_PUBLISH_NON_CANCELLABLE`: Cancellation is forbidden once `Publishing` starts (`409 Conflict`) and cannot race atomic cutover.
     - `INV_MONOTONIC_WORKER_FENCING`: Stale worker events carrying an older `build_epoch` or expired lease are rejected fail-closed.
     - `INV_PIN_AND_ORPHAN_SAFETY`: Parent/step-cache GC pins remain held throughout `Queued | Building | Publishing` and are released on every terminal exit (`Ready | Failed | Cancelled`), and abandoned `Waiting`/`Uploading` or expired-lease `Building` jobs converge cleanly (`INV-L14`).

### Phase 2 — Deterministic Base Cache, `full_cache_key` Short-Circuit & Unified `OCI Layer + Step` CoW Tree

- Deterministic `mke2fs` (`-U`, `-E hash_seed`, `E2FSPROGS_FAKE_TIME=0`, `-O ^metadata_csum_seed,^has_journal`, fixed default sparse logical root size with on-demand `resize2fs`) eliminating non-determinism and ext4 `jbd2` journal write amplification.
- Unified **OCI Layer + Build Step CoW Tree**: treat public anonymous OCI layers (`chain_id = sha256(parent_chain_id || diff_id)`) and mutating `Run`/`Copy` steps uniformly as content-addressed nodes emitting immutable 4 KiB `DiskDeltaRef` objects (public anonymous OCI base layers shared globally across tenants; private `registry_auth_ref` layers, `Run`/`Copy` steps, and `full_cache_key` hits strictly tenant-scoped).
- Complete `full_cache_key` short-circuit (covering `tenant`, `resolved_oci_digest | parent`, `steps`, `arch`, `isolation_class`, VM shape, `tap`, `gpu`, `guest_agent_sha256`, `compat_class_id`) for zero-VM millisecond reuse.
- Per-step disk-only `DiskDeltaRef` checkpoints using `LazyCowRootfsDevice` sealed generations (`export_active_dirty_extents` exporting only the current layer/step's 4 KiB dirty blocks, eliminating cumulative delta bloat) with longest-prefix `Fork(RestoreMode::Disk)` resume and object-level Mark-Sweep / LRU GC.
- Clean separation of pre-`StartCmd` build disk checkpoints from post-`ReadyCmd` `GoldenSnapshot` (preventing runtime logs/PID files from leaking into child templates).

### Phase 3 — Multi-Blob Flat Runtime View, Object-Level Mark-Sweep GC & Pure-Rust OverlayBD Read Adapter

- Backward-compatible flat multi-blob runtime view inside `RootfsChunkIndex` (`SeekableMemoryChunk::blob_id` + `MemoryChunkIndex::extra_blobs` + `chain_depth`, implemented in `LayerStore::derive_multi_blob_rootfs_chunk_index`) so hundreds of derived `Ready` templates share immutable ancestor layer/step delta blobs directly at runtime with $O(1)$ lookup and zero Pack Compaction (strictly object-level Mark-Sweep GC verified in [formal/ilvm/flat_rootfs_gc.ilvm](../../formal/ilvm/flat_rootfs_gc.ilvm) and [crates/mabox-core/src/fsm/flat_rootfs_gc.rs](../../crates/mabox-core/src/fsm/flat_rootfs_gc.rs), `INV-S28` / `INV-L15`; chains reaching `MAX_FLAT_VIEW_CHAIN_DEPTH = 16` auto-materialize a fresh immutable flattened rootfs blob without mutating any historical manifest).
- Pure-Rust read-only OverlayBD/`zfile` Referrer adapter (`crates/mabox-oci/src/overlaybd.rs`, `crates/mabox-storage/src/overlaybd.rs`, and `crates/mabox-ublk/src/overlaybd.rs` implementing `CowBlockDevice`) for zero-conversion streaming of pre-accelerated ACR images wrapped with a 4 KiB writable `CoW` overlay.
- Complementary CI OCI `diff_ids` prefix optimization tracked in `#97`.

### Phase 4 — Full Dockerfile Support (`BuildEngine::Buildkit` + `mabox-vfs` Zero-Credential Cache)

- **All `Dockerfile` builds route cleanly through `PureBuildEngine::Buildkit`** via optional `TemplateSpec::dockerfile` (`DockerfileBuildSpec`) inside an ephemeral isolated build microVM (no custom half-compatible Dockerfile parser to maintain; 100% compatibility with multi-stage builds, `ARG`, heredocs, `.dockerignore`, and `--mount=type=cache/secret/bind`).
- **Zero-New-Proxy Cache via Existing `mabox-vfs` (`MountKind::ObjectStore`)**:
  - `buildkitd`'s random-write `cache.db` / `boltdb` stays on the build VM's ephemeral local disk (strictly respecting `AGENTS.md` §1).
  - BuildKit `--import-cache type=local,src=/mnt/build-cache` / `--export-cache type=local,dest=/mnt/build-cache` targets a host-managed `mabox-vfs` `MountKind::ObjectStore` mount (`crates/mabox-node/src/buildkit.rs`, pure streaming immutable OCI-layout `blobs/sha256/*` + per-template `index.json` under `build-cache/<tenant>/<template_id>/`).
  - Inherits zero cloud credentials inside the VM (compatible with S3, R2, GCS, OSS, and MinIO without STS), shared host NVMe cache + `#85` AZ Peer CAS + `FUSE_PASSTHROUGH`, and host-enforced tenant prefix isolation + quota limits.
- **Direct Target `ext4` Export & Fail-Closed Security Invariants** (`INV-S29`, `INV-L16`, verified in [formal/ilvm/buildkit_sandbox.ilvm](../../formal/ilvm/buildkit_sandbox.ilvm) and [crates/mabox-core/src/fsm/buildkit_sandbox.rs](../../crates/mabox-core/src/fsm/buildkit_sandbox.rs)):
  - BuildKit writes final rootfs directly to an attached target block device (`/dev/vdc`) via `--output type=local,dest=/mnt/out_ext4`, skipping tar compression/extraction, and hands off to `mabox` to validate the ext4 superblock magic (`0xEF53`) strictly in userspace and ingest opaque bytes into CAS.
  - **Three mandatory fail-closed boundaries**: (1) the host kernel **never mounts** `/dev/vdc` from an untrusted build VM (host reads opaque bytes into CAS only; L1 targets use userspace EROFS packing); (2) `RUN` sub-containers are isolated from `/mnt/build-cache` and `AF_VSOCK`; (3) outbound network remains governed by `mabox-proxy` allowlists + unconditional IMDS blocking.

## 4. Consequences

- Zero-downtime template rebuilds (`active_build_id` never regresses on in-flight or failed builds).
- Clean foundation for cancellation, worker crash recovery, large-context CAS uploads, step caching, and Dockerfile frontends without breaking any existing `mabox` API or cold-start fast path.
