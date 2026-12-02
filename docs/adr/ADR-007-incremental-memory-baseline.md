# ADR-007 Incremental memory checkpoint baseline

## Status

Accepted as the next performance baseline. Full snapshots remain the portable
fallback until the incremental path has passed restore and crash testing.

## Evidence

The current Firecracker full-memory path was measured on GKE with a 256 MiB
guest. The v8 image recorded a 1.226–1.227 s memory import and a 2.681–2.988 s
end-to-end snapshot. The v9 prepared-transport path recorded a 1.359–1.360 s
memory import and a 2.302–2.554 s end-to-end snapshot. Compression changed the
work distribution but did not remove the full memory read.

The public implementations use a different state model for the fast path:

- AgentENV is the closest reference implementation for this project. It
  captures Firecracker state separately from OverlayBD memory and rootfs
  layers, records dirty/present memory ranges into sealed layers, and resolves
  runnable `image.json` stacks through a node-local cache. Its repository has
  distinct staging, committed, and runtime-materialized ownership boundaries,
  with OSS and optional P2P distribution.
- CubeSandbox takes one full memory base, then uses Linux soft-dirty tracking
  to persist only pages dirtied since the previous checkpoint. Its CubeCoW
  storage uses `FICLONE` reflinks for metadata-only volume snapshots and
  clones.
- E2B Runtime diffs memory and rootfs against a template, serves template
  memory lazily through `userfaultfd`, and exports dirty blocks on pause.
- Firecracker exposes `SnapshotType::Diff` and KVM dirty-page tracking, but
  marks diff snapshots developer preview. A diff memory file is generally not
  independently resumable and must be rebased onto its ordered base chain.

## Decision

Implement the first incremental baseline as a feature-gated memory chain:

```text
full base memory
  -> ordered dirty-page delta 1
  -> ordered dirty-page delta 2
  -> ...
```

The durable manifest will name the base memory object and ordered delta objects.
The full VM state associated with the newest delta is retained. A restore path
must either rebase the chain into a full memory file before `SnapshotLoad` or
use a lazy memory backend that resolves pages through the chain. The manifest is
published only after the chosen restore representation is durable, so the
existing pause, cross-node restore, fork, and autopause semantics remain intact.

Rootfs snapshots retain the existing atomic copy path on ordinary filesystems.
FICLONE materialization remains a follow-up prototype because it needs a safe
filesystem adapter, capability reporting, and parent/child write-isolation
tests before it can replace the copy fallback.
Remote CAS publication continues to use the lease plus manifest barrier from
ADR-006.

The first implementation will measure three modes separately:

1. full Firecracker snapshot, the current fallback
2. Firecracker diff chain with local rebase
3. dirty-page memory backend with lazy restore, when the host supports it

The scheduler and control plane will see one checkpoint reference. The runtime
chooses the representation from node capabilities and falls back to full mode
when a chain cannot be restored safely.

AgentENV is the implementation baseline for the next prototype. We will first
match its memory-layer and runtime-cache data path behind our existing
`CheckpointManifest` API, then add the distributed publication and lazy restore
pieces. The API and durable manifest semantics remain native to mabox.

The first storage slice is now implemented behind the existing manifest
contract. `memory_layers` stores ordered sparse 2 MiB CAS chunks, and restore
rebases them onto the full base image when no lazy block backend is available.
The node enables Firecracker `Diff` snapshots only with
`MABOX_INCREMENTAL_SNAPSHOTS=true`; the first checkpoint remains full and any
unsupported sparse filesystem or failed diff import returns to the existing
pause recovery path. This slice reduces remote bytes but does not yet provide
AgentENV's shared OverlayBD/ublk page-cache path.

Restore now verifies each referenced immutable CAS object once under the
storage mutation lock and reuses that verified object for writable-layer and
memory materialization. A damaged local object still triggers remote refetch
and digest verification before restore proceeds. This removes duplicate
full-file hashing without weakening the durable-manifest or cross-node
integrity contract.

The first cloud A/B run on a single `n2-standard-4` GKE worker passed the
existing lifecycle, autopause, cross-node contract, and fork-start checks. The
full checkpoint measured 2.42 s end to end. The subsequent diff checkpoint
measured 3.91 s because the current S3mock publication path still uploads the
dirty chunks synchronously and reuses the full writable-layer import. A later
single-worker run with the remote-CAS existence check enabled measured 2.331 s
for the full checkpoint and 3.834 s for the diff checkpoint. The diff run also
restored a fork child and verified the guest marker from the memory layer.
These are single samples, so they establish a cloud correctness and A/B
baseline rather than a p95 claim or a causal attribution to CAS deduplication.
The latest diff run still spent 1.907 s in remote publication. A restore bug
found during these runs, where node restore materialized the base over the
already rebased memory file, is fixed by using the private rebased file for
layered manifests.

Remote CAS publication now performs a provider-native existence check after the
local digest and length checks. Existing immutable blobs are skipped while the
checkpoint lease and manifest barrier remain unchanged. This removes repeated
uploads for shared base, writable, VM-state, and memory-layer objects, but it
does not remove the per-checkpoint manifest commit or the remote latency of a
new object.

The transport path now has a bounded streaming variant for both S3-compatible
and native GCS stores. The import pass computes the logical digest while the
checkpoint source is read. A zstd encoder can then feed the remote upload
through a bounded channel without writing a second compressed file to local
disk. Incompressible input is deleted remotely and falls back to the raw CAS
object. Adapters without streaming support retain the previous staged-file
fallback. The regression suite covers the no-staging path.

Incremental dirty chunks in a remote-backed checkpoint no longer call `fsync`
individually before upload. The remote manifest barrier remains the durable
commit point, while local-only checkpoints retain per-object synchronization.
This removes a storage flush per dirty extent without changing restore or
cross-node durability semantics.

The GKE harness accepts `MABOX_E2E_CHECKPOINT_REPEATS` to produce repeated
pause/resume samples on one sandbox. `scripts/summarize-checkpoint-timings.py`
calculates min, median, inclusive p95, and max for each worker phase. The
existing cloud evidence remains a two-sample baseline until this repeat mode is
run on the target GKE image.

The first repeat run on one `n2-standard-4` worker was aborted after the sixth
checkpoint because the co-located control Pod failed its liveness probe and
restarted while the node was doing checkpoint work. A follow-up run on one
`n2-standard-8` worker completed 12 durable checkpoints, including the full
base, ten explicit repeats, and autopause. The inclusive p95 of
`checkpoint_commit` across all 12 samples was 3.493 s. The ten repeat diffs had
a median of 2.910 s and an inclusive p95 of 3.493 s. The full base took 2.163 s
and remote publication stayed the largest phase, with a 1.440 s p95. Fork
restore read back the guest marker successfully and the node had no control
registration loss in the completed run. These results are a stable sampling
baseline for the current synchronous publication path, not evidence that the
streaming transport alone caused the improvement because the image, machine
size, and sample count changed together.

A second `n2-standard-8` run enabled `MABOX_OBJECT_STORE_PRECOMPRESS_IMPORT`
and completed seven samples with the same lifecycle and fork marker checks.
The five explicit repeat diffs had a median `checkpoint_commit` of 2.849 s and
an inclusive p95 of 3.177 s. Their remote publication p95 was 1.212 s. The
non-precompressed run had ten repeat diffs with a 2.910 s median and 3.493 s
p95. The sample counts and run noise prevent a causal speedup claim, but the
streaming path is now exercised by a cloud workload and its evidence records
the benchmark configuration.

A corrected artifact-image run on one `n2-standard-8` GKE worker generated the
full base, ten repeat diffs, and the autopause checkpoint. The partial timing
evidence recorded an inclusive `checkpoint_commit` p95 of 3.339 s and median
of 2.508 s across 12 checkpoints. `remote_publish` had a 1.332 s p95 and
806 ms median. `memory_import` had a 1.215 s p95 because the full base was
included, while repeat diffs ranged from 107 to 417 ms. All ten repeat
pause/resume operations completed. The run stopped while waiting for the
autopause resume observation, so it is performance evidence only and does not
replace the earlier complete lifecycle runs. Its raw log and derived summary
are retained under `target/evidence/gke-lazy-fallback2`.

The conditional-CAS image completed the full base and eight repeat
pause/resume cycles before the control plane observed a failed restore on the
ninth repeat. The ten completed checkpoint samples had a median
`checkpoint_commit` of 2.303 s and an inclusive p95 of 3.291 s.
`remote_publish` had a 1.472 s p95 and 633 ms median. `memory_import` had a
1.227 s p95 and 85 ms median. This run is useful for phase attribution, but it
is not a complete lifecycle result and does not establish a causal improvement
from conditional CAS. Its failure evidence is retained under
`target/evidence/gke-conditional3`.

The failed observation occurred after the benchmark's default 120-second
lease expired during the long repeat sequence. The harness now raises the
lease to ten minutes automatically for repeat workloads unless an explicit
lease value is supplied, so lease expiry is not conflated with restore latency.

## Rejected alternatives

Making `SnapshotType::Diff` the only representation would expose a developer
preview format as the durable public contract and would break restore when a
base layer is missing.

Returning before the remote manifest is committed would lower latency by
weakening the current checkpoint guarantee. A separate explicitly local
checkpoint primitive can be added later, but `pause` keeps its durable meaning.

## References

- Firecracker snapshot support: <https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md>
- CubeSandbox architecture: <https://github.com/TencentCloud/CubeSandbox/blob/master/docs/architecture/overview.md>
- CubeSandbox snapshot restore: <https://github.com/TencentCloud/CubeSandbox/blob/master/hypervisor/docs/snapshot_restore.md>
- E2B Runtime architecture: <https://github.com/e2b-dev/runtime/blob/main/docs/ARCHITECTURE.md>

The conditional-CAS rerun with the corrected ten-minute repeat lease completed the
full base, ten repeat pause/resume cycles, the fork smoke, and the autopause
checkpoint on one `n2-standard-8` GKE worker. The inclusive 12-sample
`checkpoint_commit` p95 was 2.856 s with a 2.202 s median. `remote_publish`
had a 1.154 s p95 and 628 ms median. `memory_import` had a 1.126 s p95
because the full base was included, while the repeat diffs were tens of
milliseconds. `firecracker_snapshot` was 1.36 ms median. The fork and durable
lifecycle markers completed, and the cluster cleanup was requested after the
run. The raw evidence and derived summary are under
`target/evidence/gke-conditional4`.

The compressed CAS publication path now sends a prepared compressed object
directly through the backend's conditional write. It no longer performs a
separate existence HEAD before a GCS `ifGenerationMatch=0` write. Legacy raw
objects remain readable through the existing compressed-store fallback. This
changes one remote round trip for prepared immutable objects without changing
the manifest barrier or restore representation.

Node timing now also emits a `guest_exec` phase when checkpoint timing is
enabled. The phase measures the first command after restore or resume through
the guest-agent round trip, so future lazy-restore runs can separate VM
restore completion from first-command latency and cache warm-up.

The storage regression suite now uses a backend with native conditional-write
semantics to verify that prepared compressed CAS publication performs two
conditional writes for two attempts and zero existence probes. This isolates
the round-trip reduction from the larger GKE checkpoint workload.

The local checkpoint benchmark now exercises a 256 MiB sparse memory image and
2 MiB dirty delta without KVM. The repeated development-filesystem runs in
`target/evidence/local-baseline-final` put incremental p95 between 123 and
130 ms for the tested chunk sizes. Earlier runs of the same harness varied more
widely when the filesystem cache and build state changed, so this evidence is
used for algorithmic and phase-regression checks rather than a fixed local
latency promise. It does not represent nested KVM, network-attached disks, or
remote object-store latency.

The same local matrix compared 64 KiB, 1 MiB, 2 MiB, and 4 MiB dirty-memory
chunks for 64 KiB and 2 MiB deltas. No chunk size separated from the others
beyond run-to-run noise on this filesystem. The 2 MiB default remains the
portable choice until a networked-object-store run supplies a signal.

The compression benchmark in the same evidence directory used a 16 MiB
zero-filled input and a deterministic high-entropy input. Zstd reduced the
zero-filled object to 530 bytes, while the high-entropy object stayed at its
raw 16 MiB size after the incompressible-input fallback. Compression remains
enabled as an adaptive transport optimization, with the raw object as the
durable fallback.

Phase attribution also exposed a local metadata tax. `checkpoint_commit` was
roughly one second slower than the measured import and remote-publish phases
because every commit scanned all manifests and synchronously rewrote the
GC-only `refs.json` index. Checkpoint publication now writes and syncs the
manifest, then defers reference-index rebuilding to GC or the explicit rebuild
API. The manifest remains the durable visibility point, and a stale derived
index is rebuilt before sweeping. This preserves crash recovery while removing
an unrelated full-manifest scan from the hot path.

The low-cost GKE validation used one `n2-standard-4` nested-virtualization
worker, a 256 MiB workload, PostgreSQL 17 and S3Mock inside the cluster. The
first run completed the lifecycle and checkpoint path but exposed a separate
control-server failure. Its single-threaded HTTP loop blocked `/healthz` while
the durable checkpoint request was in flight, so Kubernetes restarted the
control Pod and autopause reconciliation lost its connection. The cloud run
recorded a checkpoint p95 of 4.682 s and is retained as failure evidence under
`target/evidence/gke-opt-local`.

The control server now accepts connections on worker threads and serves the
static liveness response without waiting for the control-plane mutex. A second
run with the same node class completed create, exec, pause/resume, durable
checkpoint, autopause, audit, fork, cross-sandbox marker execution, and
destroy. Four checkpoint samples had a 2.070 s median and 2.207 s inclusive
p95. The phase p95 values were 1.218 s for memory import, 607 ms for remote
publication, 226 ms for writable import, and 160 ms for the Firecracker
snapshot. The successful evidence is under `target/evidence/gke-opt-http`.

The follow-up two-node run used the corrected node image and disabled the
temporary control PVC. It completed source-node failure recovery, cross-node
restore, cross-node guest marker execution, fork restore, autopause, audit, and
destroy. The cross-node marker returned `mabox-e2e` after restore. Its two
checkpoint samples had a 2.323 s median and 2.352 s p95. The same run measured
1.186 s median memory import, 658 ms median remote publication, 226 ms median
writable import, and 166 ms median Firecracker snapshot. Restore measured
1.520 s median memory and 1.650 s median storage on the fork path. Evidence is
under `target/evidence/gke-opt-2b`.

A subsequent single-worker `n2-standard-4` run replaced both in-cluster
fixtures with native GCS over GKE Workload Identity and an externally managed
Cloud SQL PostgreSQL 17 instance (`ENCRYPTED_ONLY`, `GOOGLE_MANAGED_CAS_CA`,
`sslmode=verify-ca` with mounted server CA). The run exposed and verified fixes
for two cloud-backend bugs: `GcsObjectStore::is_not_found` previously missed
structured gRPC `Code::NotFound` (`NOT_FOUND` / `No such object`) errors on
missing blobs, and `PostgresStore` did not translate `verify-ca` / `verify-full`
for the `postgres` driver or configure OpenSSL peer/hostname verification per
`sslmode`. With both fixes deployed, the cluster ran with only the control and
node Pods (`in_cluster_database=false`, `in_cluster_object_store=false`,
`database_ca_configured=true`), persisted 9 durable objects (40.82 MiB total,
including zstd-compressed CAS layers and two manifests) to GCS, and completed
create, exec, lease renewal, pause/resume, autopause, audit, fork restore with
guest marker `mabox-e2e`, and destroy. Its two checkpoint samples measured
2.277 s and 2.474 s `checkpoint_commit` (1.203 s median memory import, 693 ms
median native GCS `remote_publish`, 232 ms median writable import, 140 ms
median Firecracker snapshot, 9.05 ms Firecracker restore, 1.576 s memory
restore, and 1.649 s storage restore). Evidence is under
`target/evidence/gke-gcs-external-pg`.

## Lock-free storage fast path and verified-fingerprint cache

A subsequent local optimization pass removed every lock from `mabox-storage`:
the global `StoreLock` (`gc.lock` spin-file) was eliminated from all CAS,
checkpoint, and restore paths (replaced by a non-blocking atomic `GcGuard`
scoped solely to `gc()` / `gc_remote()`), and `GcsChannelSource` replaced its
blocking `std::sync::Mutex<std::sync::mpsc::Receiver<_>>` with an asynchronous
lock-free `tokio::sync::mpsc` channel. `LayerStore` now caches verified
`(dev, ino, size, mtime, ctime)` metadata fingerprints in a lock-free `papaya`
concurrent map for immutable blobs `>= 64 KiB` (recorded after hot-cache hard
linking so `st_ctime` matches), eliminating redundant 256 MiB SHA-256 passes on
incremental checkpoints while still detecting in-place corruption or truncation.
`import_memory_delta_unlocked` defers cache capacity scans to once per layer,
`CompressedObjectStore::put_precompressed_if_absent` checks remote existence
before re-compressing or re-streaming existing blobs, and remote upload/prefetch
workers are bounded to 8 threads via lock-free `AtomicUsize` work indices.

Local release benchmarks (`cargo bench -p mabox-storage`) improved as follows:

- `local-cas` resolve throughput: `2,818 ops/s` to `63,345 ops/s` (22.5x).
- `local-checkpoint` (256 MiB memory, 2 MiB dirty, 2 MiB chunk, 5 repeats):
  incremental p50 `127.54 ms` to `42.01 ms` (3.04x), p95 `130.21 ms` to
  `47.05 ms` (2.77x).
- `local-checkpoint` (256 MiB memory, 2 MiB dirty, 64 KiB chunk, 5 repeats):
  incremental p50 `129.92 ms` to `40.37 ms` (3.22x), p95 `134.34 ms` to
  `44.10 ms` (3.05x).

## Wave 2: CoW reflink materialization, deferred `refs.json`, and transport polish

A second zero-lock optimization pass targeted materialization, I/O buffer churn,
and node/runtime transport round-trips:

- **`mabox-storage` CoW reflink (`copy_atomic`)**: replaced physical `fs::copy`
  with `reflink_copy::reflink_or_copy` (O(1) APFS `clonefile` / Linux XFS &
  Btrfs `FICLONE` with automatic `fs::copy` fallback) while preserving atomic
  temp-file rename and copy-on-write parent/child isolation.
- **Deferred GC index rebuilds**: removed synchronous `rebuild_refs_unlocked()`
  from `pin_verified_unlocked`, `unpin_owner_unlocked`, and `remove_checkpoint`
  (`gc()` already rebuilds `refs.json` before sweeping; `rebuild_refs()`
  remains explicit).
- **Reusable thread-local 128 KiB I/O buffers**: eliminated per-call 128 KiB
  heap allocations across streaming SHA-256 hashing and copy paths using a
  reentrancy-safe `thread_local!` buffer (`try_borrow_mut` with fallback).
- **Node, Firecracker, protocol, and guest-agent polish**: `mabox-node-agent`
  now uses a persistent HTTP/1.1 keep-alive `ControlClient` (`TCP_NODELAY`,
  30 s TTL DNS cache invalidated on connect error, adaptive zero-sleep re-poll
  while work is pending); `mabox-firecracker` adds `FirecrackerSession`
  keep-alive UDS reuse across multi-step VM boot; `mabox-node` replaces the
  1-byte lazy-memory response loop with bounded `BufReader::read_until` and
  replaces fixed 5 ms / 25 ms readiness sleeps with capped exponential backoff
  (`1..16 ms`); `mabox-protocol` coalesces 4-byte length prefix + payload into
  a single `write_all`; `mabox-guest-agent` truncates output vectors in place.

Measured local release benchmarks (`cargo bench -p mabox-storage`, 5 repeats):

- `local-cas` write throughput: `67.04 MiB/s` to `70.42 MiB/s`.
- `local-checkpoint` (256 MiB memory, 2 MiB dirty, 2 MiB chunk): full capture
  `170.11 ms` to `125.96 ms` (-26.0%), incremental p50 `42.01 ms` to
  `38.01 ms`, p95 `47.05 ms` to `43.96 ms`.
- `local-restore` (256 MiB memory + rootfs via CoW reflink): full restore
  p50 `20.00 ms` / p95 `22.95 ms` (~12.8 GiB/s effective); 5-layer incremental
  restore p50 `43.86 ms` / p95 `50.91 ms`.
