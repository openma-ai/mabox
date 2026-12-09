# ADR-023: Tier-2 Immutable Striped Write-Back `LoadingCache` & Storage PD Disaggregation

- **Status**: Accepted
- **Date**: 2026-12-09
- **Issues**: `#148` (Tier-2 Striped Write-Back), `#85` (Tier-2 `CacheOnly` NVMe Ring), `#121` (`mabox-wal` Fixed-Shard Quorum WAL)
- **Related ADRs**: [ADR-018](ADR-018-fvdd-sans-io-core-and-verification-matrix.md), [ADR-019](ADR-019-memory-layer-compaction-pareto-frontier.md), [ADR-021](ADR-021-oss-bdp-adaptive-pack-and-generational-gc.md)

## 1. Context & Architectural Principle ("Storage PD Disaggregation")

General-purpose distributed filesystems (Ceph, DeepSeek 3FS, JuiceFS) traditionally force two physically opposite I/O workloads through a single protocol stack (distributed metadata transactions + CRAQ `clean/dirty` chain replication):

1. **Latency-sensitive small mutable random writes (`Decode-like`)**: 4 KiB `ext4` / `sqlite` / `git` / compiler `fsync` mutations requiring monotonic fencing, leader/quorum consensus, and sub-millisecond `RPO = 0` durability.
2. **Bandwidth-intensive large immutable chunks (`Prefill-like`)**: 4–16 MiB content-addressed Spot preemption dumps, GPU VRAM checkpoints, and `1 -> 50` cross-host Fork fan-outs where chunks are strictly immutable (`SHA-256` content-addressed) and never modified in place.

Forcing both workloads into one protocol degrades both: CRAQ + FoundationDB metadata chains add unacceptable latency to 4 KiB POSIX writes and 3× write/capacity amplification to large immutable checkpoints, while small-block WALs waste throughput on multi-gigabyte memory dumps.

Following `mabox`'s Pareto-frontier architecture (`AGENTS.md`), we strictly disaggregate the two paths:

- **Mutable 4 KiB POSIX `ext4` random writes** stay exclusively on `#121` (`mabox-wal`: fixed-shard NVMe 2-of-3 quorum WAL behind Linux `/dev/ublkb`).
- **Small same-node snapshots** stay exclusively on the existing node-local `upload_queue.rs` (zero extra network hops).
- **Large immutable multi-chunk bursts & cross-host fan-out** (`#148`) stream directly into the same-AZ Tier-2 `CacheOnly` NVMe ring (`#85`) via Rendezvous Hashing (HRW) with **zero metadata coordinator RTT, zero CRAQ `clean/dirty` state machine, and zero FDB Chain Table**.

## 2. Decision

### 2.1 Layer-1 Pluggable `ClusterRingDiscovery` (Zero PG / Zero DCS Standalone Mode)

In [crates/mabox-storage/src/discovery.rs](../../crates/mabox-storage/src/discovery.rs), we introduce `ClusterRingDiscovery` with three zero-database providers:

- `ControlPlanePollDiscovery` (zero-config default wrapping control-plane heartbeat/poll snapshots)
- `StaticClusterDiscovery` (explicit peer list for bare-metal and standalone Tier-2 pools)
- `DnsClusterDiscovery` (Kubernetes headless Service A/AAAA discovery)

`PeerHintDirectory::sync_from_discovery` synchronizes the HRW ring while failing closed (preserving the last known healthy ring) if discovery transiently errors.

### 2.2 Tier-2 Immutable Striped Write-Back & `R = 1` / `R = 2/3` Chained Pipeline

In [crates/mabox-storage/src/writeback.rs](../../crates/mabox-storage/src/writeback.rs) and [crates/mabox-node/src/peer_server.rs](../../crates/mabox-node/src/peer_server.rs):

- **Fail-Closed Opt-In**: `PeerServerConfig::allow_writeback` defaults strictly to `false` on compute worker nodes (`405 Method Not Allowed`). Only dedicated Tier-2 `NodeRole::CacheOnly` nodes opt in with `writeback_store: Some(...)`.
- **`PUT /v1/peer/writeback/blobs/{digest}`**:
  - Streams immutable 4–16 MiB chunks into `<root>/staging/writeback/.tmp.<digest>.<gen>.<pid>.<nonce>` with incremental hardware-accelerated SHA-256 verification.
  - When `WriteBackReplication::Chained { replicas: 2 | 3 }` is requested, `X-Mabox-Chain-Next` pipelines the byte stream synchronously `[N1 -> N2 -> N3]` in a single pass; the tail commits first and unwinds `201 Created` back to the head.
  - On verified quorum, each node atomically renames `.tmp -> objects/sha256/...`, hard-links into `cache/hot/`, pins the digest via `LayerStore::pin_upload_digests` (making cache-pressure LRU eviction impossible while dirty, `RPO = 0`), and appends a crash-recovery record to `writeback-pins.jsonl`.
  - Immediately upon `201 Created`, any compute host in the AZ can hot-read the chunk via `GET /v1/peer/blobs/{digest}` **before Layer-0 OSS/R2 archival completes**, eliminating source-compute `429` saturation on `1 -> 50` Fork fan-outs.
  - Concurrent duplicate writes for identical content-addressed digests coalesce cleanly on an in-flight `Condvar` (zero spurious `409` on shared/zero 4 MiB pages), and an RAII `ActiveStageGuard` guarantees zero wedged writers on any error or unwind.
  - Corrupted/truncated streams fail closed with `400 Bad Request` and unlink `.tmp.<nonce>` immediately; abandoned `.tmp.<nonce>` blobs are reclaimed by `sweep_orphan_temps` strictly after `temp_orphan_ttl` without racing active writers.
- **Parallel Background OSS Archival & Post-OSS Replica Pruning (`DELETE /v1/peer/writeback/replicas/{digest}`)**:
  - Each Tier-2 node runs parallel background archiver workers (`archiver_concurrency`, default `4`) uploading dirty-pinned chunks to Layer-0 OSS/R2 (`N` Tier-2 nodes × `4` workers = `4N` parallel OSS upload streams).
  - Strictly **after** OSS confirms durability, the chunk flips `DirtyPinned -> CleanCached`, unpins from `LayerStore` (becoming an evictable hot read cache), and the chain head sends `DELETE /v1/peer/writeback/replicas/{digest}` (`X-Mabox-Oss-Archived: true`) to secondary chain peers.
  - Secondary peers refuse pruning with `409 Conflict` unless `X-Mabox-Oss-Archived: true` is present, reclaiming extra copies back to **`1.0×` hot NVMe footprint** (3× better hot-set NVMe capacity efficiency than 3-replica CRAQ).

## 3. Formal Verification Gate (`ILVM v0.7.0+` + Pure Sans-I/O FVDD)

Protocol safety and liveness are formally modeled in [formal/ilvm/tier2_writeback.ilvm](../../formal/ilvm/tier2_writeback.ilvm) (`INV-S20`, `INV-L7` in [formal/invariants.md](../../formal/invariants.md)) and compiled to the 5-file pure FVDD core [crates/mabox-core/src/fsm/checkpoint/tier2_writeback_v1/](../../crates/mabox-core/src/fsm/checkpoint/tier2_writeback_v1/mod.rs), locked in step with [crates/mabox-core/src/fsm/checkpoint/tier2_writeback.rs](../../crates/mabox-core/src/fsm/checkpoint/tier2_writeback.rs):

- **Explicit model check**: `OK` — 281 states, 696 edges, 5 safety invariants + 2 strong-fair liveness properties, `truncated: false`, `u64_bound_clipped: false`, 6/6 reachable checkpoints.
- **Mutation testing (`--mutate`)**: **19/19 mutants killed (100%)**.
- **Concurrency interleaving (`--concurrency 2`)**: `OK` — 1,065 states, 5,451 edges (proved POSIX `.tmp.<nonce>` `temp_gen` non-aliasing under concurrent stale sweep retries).
- **Unbounded Z3 SMT BMC (`--smt --mode bmc --depth 6 --solver z3`)**: `SAFE_BOUNDED` (304.7 ms, unbounded `u64`).
- **Live runtime trace validation (`ilvm trace-check`)**: 7/7 live HTTP `PUT -> OSS Put -> Post-OSS Prune` events verified (`@stage_temp -> @commit_chain -> @oss_put -> @prune_replica`).

## 4. Real-Hardware Linux 7.0 Local NVMe + Same-Region GCS (`US-CENTRAL1`) Ablation

Measured in `--release` on GCP `n2-standard-16` (`us-central1-a`, Linux `7.0.0-1021-gcp`, 16 vCPU Intel Xeon, 375 GiB Local PCIe NVMe SSD `/dev/nvme0n1`) paired with a temporary same-region `US-CENTRAL1` GCS bucket (page caches dropped via `/proc/sys/vm/drop_caches` before each phase; VM and bucket destroyed & audited immediately after run):

| Workload / Metric | OFF (Baseline: Single Compute Host + Direct GCS) | ON (`#148`: 3-Node Standalone Tier-2 NVMe Ring) | Improvement |
| :--- | ---: | ---: | :--- |
| **256 MiB Spot/VRAM Burst Ingress (`64 × 4 MiB`, `R=1`)** | `3,052.66 ms` (`83.86 MiB/s`) | **`234.02 ms` (`1,093.91 MiB/s`)** | **13.04× faster** (HRW `[22, 21, 21]`, 0/64 dirty evicted) |
| **256 MiB Real `US-CENTRAL1` GCS Archival** | `3,052.66 ms` (1×4 streams) | **`959.70 ms`** (WAL replay + 3×4 = 12 streams) | **3.18× faster** parallel cloud archival |
| **64 MiB Chained `R=2` `[N1->N2]` Synchronous Commit** | `763 ms` equiv. direct GCS (`83.86 MiB/s`) | **`97.14 ms` (`658.85 MiB/s`)** | **7.86× faster** with synchronous 2-node `RPO=0` |
| **Steady-State Hot NVMe Footprint (Post-OSS)** | `3.00 copies` (ref. 3-replica CRAQ) | **`1.00 copy`** (auto-pruned after GCS ack) | **3.0× better NVMe hot-set capacity** |
| **`1 -> 50` Fork Fan-Out (64 MiB, before GCS)** | `5/50` ok (`45` failed), `72` × `429`, `240.62 MiB/s` | **`50/50` ok, `0` × `429`, `1,184.19 MiB/s`** | **100% completion, 0 `429`, 4.92× aggregate BW** |
| **Single Tier-2 `kill -9` before GCS (`32 MiB`, `R=2`)** | N/A | **100% bit-exact readback + 8/8 archived to GCS** | **`RPO = 0` verified under fault** |

## 5. Consequences & Trade-Offs

- **Zero metadata bottleneck**: Write path requires 0 PG queries, 0 DCS/FDB RPCs, and 0 CRAQ version transitions.
- **Explicit durability boundary**: `R = 1` minimizes write amplification (`1.0×`) for ephemeral/scratch/Spot bursts; `R = 2` (`2.0×` transient write amplification, `1.0×` steady-state NVMe after OSS archival) guarantees `RPO = 0` across single Tier-2 `kill -9`.
- **Future transport promotion**: The HTTP/TCP transport layer is decoupled from `Tier2WriteBackFsm` and `ClusterRingDiscovery`, enabling future Linux `io_uring` (`IORING_OP_SEND_ZC` / `SPLICE`) and `RDMA` (`ibverbs`) auto-promotion without altering the verified protocol state machine.
