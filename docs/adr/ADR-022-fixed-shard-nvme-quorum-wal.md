# ADR-022: Fixed-Shard `openraft` 2-of-3 NVMe Quorum WAL (`mabox-wal`)

## Status

Accepted and implemented (Phase 1 P0 Core) across [crates/mabox-core/src/fsm/persistence/quorum_wal.rs](../../crates/mabox-core/src/fsm/persistence/quorum_wal.rs), [crates/mabox-wal/src/lib.rs](../../crates/mabox-wal/src/lib.rs), and [crates/mabox-ublk/src/quorum_wal.rs](../../crates/mabox-ublk/src/quorum_wal.rs), with safety, concurrency, mutation anti-vacuity (`16/16` killed), and runtime trace validation verified in [formal/ilvm/quorum_wal.ilvm](../../formal/ilvm/quorum_wal.ilvm).

## Context

In bare-metal and cloud deployments without vendor-locked replicated block storage (AWS EBS, Ceph, 3FS), mutable POSIX workloads (`ext4` on `mabox-ublk`, SQLite, Kvrocks, single-instance PostgreSQL, co-located shared workspaces) face a sharp physics gap:

| Storage Layer | Commit Latency (`fsync` / `FUA`) | Durability (`RPO`) | Cold Storage Cost | Operational Complexity |
| :--- | :---: | :---: | :---: | :--- |
| Local NVMe CoW Overlay | `< 0.2 ms` | `RPO > 0` (host loss loses unarchived delta) | `1×` OSS | Low |
| Direct Group-Commit to S3 / R2 | `16–200 ms` | `RPO = 0` | `1×` OSS | Low |
| Full-Dataset Replicated Block (Ceph / 3FS) | `0.5–2 ms` | `RPO = 0` | `3×` NVMe + TB rebalancing | Very High |
| **Fixed-Shard 2-of-3 NVMe Quorum WAL (`mabox-wal`)** | **`< 1 ms` LAN** | **`RPO = 0`** | **`1×` OSS + `O(throughput × flush_window)` NVMe** | **Low (zero external DCS/PG)** |

`mabox-wal` sits on the strict Pareto frontier by replicating **only** the last `1–5 s` of unarchived append-only WAL deltas across 3 NVMe nodes before shard-sequential archival to OSS/R2 and immediate Raft log truncation (`openraft::trigger().purge_log`).

## Architecture & Decisions

### 1. Fixed-Shard `openraft` 2-of-3 Quorum with Strictly Acyclic Layer-1 Isolation

- **Zero hand-rolled consensus & zero external coordinator**: Reuses `openraft` (`0.10.2`, MIT / Apache-2.0, Tokio-native) in pure append-only WAL mode. `mabox-wal` performs leader election, epoch fencing, snapshotting, and log truncation strictly inside `openraft`, with **zero dependency on `mabox-dcs` or `mabox-control` PostgreSQL**.
- **Peer discovery**: Uses acyclic `ClusterRingDiscovery` (`StaticConfig`, `Dns`, or `Poll`).
- **Fixed shard count**: Defaults to `32` fixed Raft groups (`DEFAULT_WAL_SHARDS = 32`) across 3 NVMe nodes, routing volumes deterministically via cross-platform FNV-1a (`route_volume_to_shard(vol_id, num_shards)`). Avoids per-volume Raft heartbeat storms at `10k–100k` volumes and supports both 3-node hyperconverged and 10+ node dedicated `CacheOnly` Tier-2 topologies.
- **Pareto placement modes**: `WalPlacementMode::SameAzSpread` (default, `$0` cross-AZ transfer, `< 0.5–1 ms` commit, `RPO = 0` against host/rack/NVMe failure + async cross-AZ OSS archival) and `WalPlacementMode::CrossAzQuorum` (`RPO = 0` against full-AZ loss).

### 2. Five Hard Crash-Consistency Invariants (`INV-S19`, `INV-L6`)

1. **Shard-Level Sequential Segment Archival (`INV_SAFE_SEQUENTIAL_PURGE`)**: Because multiple volumes share one `openraft` shard, `ShardOssArchiver` archives contiguous Raft-index ranges `[start_idx..=end_idx]` of the entire shard sequentially as immutable LZ4+CRC32C segment blobs + `manifest.json` on OSS/R2, advancing `openraft::trigger().purge_log(end_idx)` strictly ONLY after both segment PUT and manifest PUT succeed (`purged_raft_index <= manifest_committed_end <= archived_segment_end <= committed_raft_index`).
2. **In-Raft Per-Volume Epoch Fencing (`INV_IN_RAFT_EPOCH_FENCING`)**: Each shard state machine maintains the compact authoritative map `vol_id -> (current_epoch, last_vol_lsn)` (~24 B/volume) via `mabox_core::fsm::persistence::QuorumWalShardFsm`. Failover submits `FenceVolume(vol_id, E + 1)` directly inside Raft; every `AppendBatch(vol_id, epoch, vol_lsn, payload)` is atomically rejected with `ErrStaleEpoch` in `openraft::apply()` unless `epoch == current_epoch`, eliminating zombie-writer split-brain inside the same consensus log. Exact duplicate retries (`vol_lsn <= last_vol_lsn` after `Ambiguous`/`Cancel`) are handled idempotently (`WalAppendOutcome::AlreadyApplied`), while gaps (`vol_lsn > last_vol_lsn + 1`) fail closed with `ErrLsnGap`.
3. **Strict Write-Order Prefix Consistency (`INV_PREFIX_WRITE_ORDER`)**: `QuorumWalCowBlockDevice<B>` wraps any `mabox-ublk::CowBlockDevice`. Every `write_at`/`discard` snapshots the prior 4 KiB block image on first dirtying since `durable_lsn`; every `flush()` (`UBLK_IO_OP_FLUSH` and `UBLK_IO_OP_WRITE | UBLK_IO_F_FUA`) submits all dirty 4 KiB blocks in strict monotonic order encoded with XOR+LZ4 (`encode_block_delta`) + `BlockDeltaOp::Discard` tombstones and end-to-end CRC32C. Before issuing the mutating Raft RPC, `QuorumWalWriterFsm` transitions `Active -> NeedsReconcile` so any `Ambiguous`/timeout forces linearizable Raft reconciliation before subsequent flushes; receiving `ErrStaleEpoch` latches `FencedOut` fail-closed.
4. **Real Power-Loss Durability on NVMe Nodes**: `SegmentWalLogStore` preallocates sequential WAL segments (`fallocate` on Linux + zero-init on all platforms) with parent-directory `fsync` on segment roll, CRC32C per-record framing with torn-tail recovery on restart, and real `fdatasync()` (`File::sync_data()`) per Raft append batch strictly before invoking `IOFlushed::io_completed`.
5. **Phased Delivery**: Phase 1 ships synchronous `REQ_OP_FLUSH / FUA -> openraft 2-of-3` (`~0.5–1.5 ms`, clean ILVM proof, zero side-channel risks). Phase 2 (optional `ExternalSync` Host Output Gate) remains strictly separate and scoped to single-response mediated protocols.

## Formal Verification & Anti-Vacuity (`ilvm v0.7.0+`)

- **ILVM Spec & Mutation Gate**: [formal/ilvm/quorum_wal.ilvm](../../formal/ilvm/quorum_wal.ilvm) verified across 5,863 states / 20,092 edges (`truncated: false`, `u64_bound_clipped: false`), 5 safety invariants + 2 strong-fair liveness properties (`LIVE_COMMITTED_LOG_PURGED`, `LIVE_RECONCILE_CONVERGES`), `--concurrency 2` concurrent failover-vs-append interleaving clean, and **`16/16` (100%) mutant kill score**.
- **SMT-LIB 2.6 Z3 Verification**: `ilvm check formal/ilvm/quorum_wal.ilvm --smt --mode bmc --depth 6 --solver z3` returns `SAFE_BOUNDED` over unbounded `u64` arithmetic.
- **Assume-Guarantee (`--env`) & Jepsen Linearizability Grounding**:
  - `ilvm check formal/ilvm/quorum_wal.ilvm --env storage:linearizable` passes (`Assume(storage:linearizable) |- QuorumWal |= Inv`), while degraded `--env storage:eventual` fails with a concrete 5-step counterexample on `INV_IN_RAFT_EPOCH_FENCING` (`@reconcile_read -> StaleRead(0)`), proving linearizable `ReadIndex` (`openraft::Raft::ensure_linearizable`) is formally necessary.
  - Real 3-node concurrent CAS (`FenceVolume`) + `ReadIndex` + mid-run Raft leader-kill history audited by `ilvm trace consistency --model linearizable --spec formal/ilvm/quorum_wal.ilvm --env storage:linearizable --strict-assumption` yields **`ASSUMPTION_HELD_APP_SAFE`** (`0` anomalies), while tampered stale-read history yields **`ASSUMPTION_BROKEN_APP_IMPACTED`**.
  - Live 3-node `openraft` checkpoint trace passes `ilvm trace check formal/ilvm/quorum_wal.ilvm`.
- **Generated 5-File FVDD Core & Pure Sans-I/O Kernel**: [crates/mabox-core/src/fsm/persistence/quorum_wal_v1/mod.rs](../../crates/mabox-core/src/fsm/persistence/quorum_wal_v1/mod.rs) generated via `ilvm build formal/ilvm/quorum_wal.ilvm --emit rust --layout fvdd`, cross-checked in lockstep against [crates/mabox-core/src/fsm/persistence/quorum_wal.rs](../../crates/mabox-core/src/fsm/persistence/quorum_wal.rs) (`ilvm_fvdd_generated_core_matches_shard_and_writer_fsm_lockstep`), passing `ilvm check --purity-check`, `ilvm check crates/mabox-wal/src` (`0.0%` ghost ratio), `bfs_verify`, and `scripts/check_fvdd.py`.

## Explicit Non-Goals

- Never routes large immutable bursts (Spot evacuation, GPU VRAM snapshots, TB training checkpoints) through `mabox-wal` (those belong to Tier-2 Write-Back `#148`).
- Never replaces HA PostgreSQL (`#90`) for `mabox-control` (preserving strictly acyclic bootstrap).
