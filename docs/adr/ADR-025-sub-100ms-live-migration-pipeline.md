# ADR-025: Sub-100ms Strictly-Consistent Live Migration Pipeline (`Base-Diff`, Bounded `/dev/shm` Streaming `LZ4` + Single-Pass `SHA-256`, and Decoupled Freeze/Prep Pacing)

- **Status**: Accepted
- **Date**: 2026-12-13
- **Issues**: `#246`, consolidating closed `#103` (codec split)
- **Related ADRs**: [ADR-007](ADR-007-incremental-memory-baseline.md), [ADR-018](ADR-018-fvdd-sans-io-core-and-verification-matrix.md), [ADR-019](ADR-019-memory-layer-compaction-pareto-frontier.md), [ADR-022](ADR-022-fixed-shard-nvme-quorum-wal.md)

## 1. Context & Real-Hardware Bottleneck

On real Cherry `amd-epyc-9355` L0 bare metal (`64 vCPU`, `188 GiB RAM`, `58 GB/s` STREAM, `16.7 GB/s` 8-thread SHA-256, `1×960 GB` NVMe XFS `reflink=1`, `10 Gbps` NIC), reusing the durable checkpoint path for live cross-node migration spends **`~1.5–3.0 s`** inside the freeze window for a 2 GiB Firecracker microVM:

1. `create_snapshot(Full)` to NVMe: `~224 ms`
2. **`memory_import` (single-threaded SHA-256 + CAS disk copy + `fsync`)**: **`~1,051 ms`** (dominant bottleneck)
3. `memory_chunk_index` + Peer/remote transfer + target restore: `~150–900 ms`

Meanwhile, `UFFDIO_CONTINUE` is kernel-incompatible with upstream Firecracker `v1.18.0`'s `MAP_PRIVATE | MAP_ANONYMOUS` UFFD memory mapping (documented in closed `#103`), and Post-Copy migration violates `mabox`'s strict-consistency contract (`INV-S1` / `INV-S3`) by introducing a source-crash split-state window.

## 2. Pareto Frontier Derivation & Closed-Form Freeze Law

Let:
- $M_{\text{diff}}$ = dirty memory bytes relative to the cluster-shared Golden Snapshot (`SnapshotType::Diff`) after pre-migration clean page-cache reclaim (`free_page_reporting`), typically `50–200 MiB` instead of `2,048 MiB` (`80–95%` payload reduction);
- $c \ge 1$ = effective LZ4 compression ratio across `256 KiB` blocks (with incompressible bypass when compressed bytes $\ge 95\%$ of raw block bytes, so $c \approx 1$ wastes zero decompression CPU);
- $R_{\text{shm}}, R_{\text{lz4}}, R_{\text{net}}, R_{\text{sha}}$ = effective `/dev/shm` copy rate, multi-core LZ4 throughput (`min(nproc/4, 8)` cores), paced NIC throughput (`85–90%` link cap), and single-pass inline SHA-256 throughput;
- $t_{\text{fix}}$ = fixed pause + `vmstate` + Firecracker restore overhead (`~15–25 ms`).

Because `/dev/shm` staging removes NVMe writes and `fsync` from the freeze path, and `256 KiB` blocks are pipelined across cores while computing single-pass SHA-256 inline on both sender and receiver (`0 ms` post-transfer scan pass), the pipelined throughput is:

$$R_{\text{pipe}} = \min\!\left(R_{\text{shm}},\; R_{\text{lz4}},\; c \cdot R_{\text{net}},\; R_{\text{sha}}\right)$$

and the strictly-consistent freeze window is:

$$T_{\text{freeze}} = t_{\text{fix}} + \frac{M_{\text{diff}}}{R_{\text{pipe}}}$$

For a typical `100 MiB` dirty diff with $c = 2.0$ over a `10 Gbps` same-AZ link (`~1.05 GB/s` paced), $T_{\text{freeze}} \approx 20\text{ ms} + 50\text{ ms} \approx \mathbf{70\text{ ms}}$ (`< 100 ms`), and over a `1–10 Gbps` cross-region WAN link (`20–100 ms` RTT), `~150–400 ms`, while keeping **100% Verified-Transfer-Before-Hydrate** (zero Post-Copy).

### Compression Codec Pareto Split (Consolidating `#103`)

- **WORM Golden Snapshots & Cold Archive (`mabox-storage/src/pack.rs`)**: `zstd` (levels `6..=9`) — maximizes storage density and cold-download reduction for write-once, read-many templates.
- **Live Migration & Hot Pause Streaming (`mabox-storage/src/live_stream.rs`)**: multi-core `256 KiB` `lz4_flex` with incompressible raw-block bypass (`>= 95%` threshold) and inline single-pass `SHA-256` trailer — maximizes wire+CPU throughput inside the sub-100ms freeze window.

### Zero-Config Pre-Copy & Deadline Decision Law

Following [AGENTS.md](../../AGENTS.md) §1–2, no marketing presets (`Fast / Balanced / Safe`) are exposed. Instead, `decide_precopy_strategy` in [live_migration.rs](../../crates/mabox-core/src/fsm/live_migration.rs) derives the exact operating point automatically:

1. **Deadline / Emergency Drain Gate**: If remaining evacuation budget $T_{\text{rem}} < 1.5 \times \left(t_{\text{fix}} + t_{\text{pulse}} + 1.2 \cdot \frac{M_{\text{diff}}}{R_{\text{pipe}}}\right)$ or the node is in emergency Spot/maintenance drain $\implies$ force **`Direct` (`k = 0`)** to minimize total wire bytes and whole-host evacuation time.
2. **Small/Fast Direct Gate**: If $\frac{M_{\text{diff}}}{R_{\text{pipe}}} \le 100\text{ ms}$ $\implies$ force **`Direct` (`k = 0`)** (pre-copy is strictly dominated).
3. **Adaptive Pulsed Pre-Copy**: Otherwise run $k = 1$ pulsed `Diff` round to measure real convergence ratio $\rho = M_1 / M_{\text{diff}}$; cut over immediately if $\frac{M_1}{R_{\text{pipe}}} \le 50\text{ ms}$ or $\rho \ge 0.5$ (diverging/slow-converging); hard cap at **`k <= 2`**.

## 3. Decoupled Freeze/Prep Pacing, Bounded `/dev/shm` & Proxy Hold-Buffer

1. **Decoupled Concurrency (`1–2` Freeze Slots vs `1–2` / `4–8` Prep Pipeline)**:
   - Pausing 8 sandboxes simultaneously on one source NIC divides bandwidth by `8×` and inflates every individual sandbox's freeze time by `8×`.
   - Active freeze-transfer slots are strictly capped at **`1–2`** per source host so each paused sandbox receives `50–100%` of paced NIC bandwidth.
   - Background prep (destination placement fan-out across healthy targets, clean page-cache drop, Firecracker/TAP shell pre-warm) runs with `1–2` concurrency in steady-state rebalancing and `4–8` concurrency in emergency drain, feeding the freeze slots back-to-back with zero NIC idle gaps.
2. **Bounded `/dev/shm` Quota + Clean NVMe Fallback**:
   - Hard host `/dev/shm` staging budget (default `512 MiB`, additionally bounded by the host 85% RAM guardrail).
   - Overflow or unavailable `/dev/shm` falls back cleanly and atomically to local NVMe staging (`StagingMode::NvmeFallback`), never risking host OOM.
   - RAII staging guards reclaim temporary files and quota reservations on every normal or error exit.
3. **Edge Proxy Cutover Hold-Buffer (`50–150 ms`)**:
   - During monotonic `epoch -> epoch + 1` cutover, `mabox-proxy` parks in-flight `/_mabox/*` requests in a bounded per-sandbox hold-buffer (`50–150 ms`, bounded waiter cap) and replays them directly against the committed target endpoint upon cutover notification, eliminating client-visible transient errors across sub-100ms migrations.
4. **Post-Cutover Async CAS Durability**:
   - Durable CAS `memory_import` and R2/S3 publishing (`LocalOnly -> Uploading -> Durable`) execute strictly **after** `CutoverCommitted` and target resume, removing `~1,051 ms` of disk copy + `fsync` from the freeze critical path.

## 4. Formal Verification (`ILVM v1.0.0` + Pure Sans-I/O FVDD)

- Modeled in [live_migration_pipeline.ilvm](../../formal/ilvm/live_migration_pipeline.ilvm) (`INV-S35`, `INV-L22` in [invariants.md](../../formal/invariants.md)) with **`21/21` (100%) mutant kill score** and `0` `u64_bound_clipped` vacuity.
- ILVM caught two real retry-idempotency bugs under `Cancel(applied=true)`:
  1. Re-entering `driver_freeze_and_stream` after a cancelled-but-applied freeze could double-count freeze slots / `/dev/shm` quota unless gated by pre-transition phase;
  2. Re-entering `driver_precopy_pulse` after `Cancel(applied=true)` could exceed `precopy_rounds <= 2` without an `expected_round` idempotency key.
- Mirrored 1-to-1 as pure Sans-I/O `LiveMigrationPipelineFsm` in [live_migration.rs](../../crates/mabox-core/src/fsm/live_migration.rs).
