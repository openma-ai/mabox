# ADR-009 Control-plane storage experiment

## Status

Proposed. The single-row JSONB PostgreSQL store remains the control-plane
baseline for compatibility tests. A normalized store will be evaluated behind
the existing `ControlStore` interface before it becomes the cloud default.

## Context

`PostgresStore` currently persists the complete `ControlState` in one row:

```sql
mabox_control_state (
  id SMALLINT PRIMARY KEY,
  revision BIGINT NOT NULL,
  state JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
)
```

Every mutation loads and serializes the complete state document. The document
contains sandbox records, operations, idempotency entries, node heartbeats,
guest execution requests and results, and audit events. This is useful for the
MVP because the state machine has one persistence boundary, but it creates a
global optimistic-concurrency point and makes the serialized payload grow with
the entire control-plane history.

The checkpoint data path has a separate bottleneck. CAS blobs and memory layers
remain in the node storage and object store. PostgreSQL stores control metadata
and must not become a chunk or guest-output database.

## Decision under test

Keep the public `ControlStore` and `ControlPlane` interfaces stable. Compare the
current JSONB store with a normalized PostgreSQL implementation using the same
state-machine operations.

The normalized schema is split into these ownership domains:

```text
sandboxes             current desired/observed state and lease columns
operations            durable lifecycle operation records
idempotency_keys      request hash and operation replay mapping
nodes                 heartbeat, capacity, and node generation
node_commands         transactional outbox for node delivery
exec_requests         fenced guest request metadata
exec_results          bounded result metadata and object references
audit_events          append-only audit records with retention
```

The sandbox primary key is `(tenant_id, sandbox_id)`. Mutations use a
per-sandbox revision and fence tuple rather than a process-wide revision. A
single transaction updates the sandbox, creates the operation, records the
idempotency key, and inserts the node outbox command. Unique constraints on
tenant-scoped idempotency keys and operation IDs preserve retry semantics.

Large stdout, stderr, CAS chunks, memory layers, and checkpoint manifests stay
in the artifact backend. PostgreSQL stores references, lengths, and digests.

## Local experiment

The local lane runs without KVM or cloud resources. It compares the two stores
with a fixed workload and one changed variable per run:

| Dimension | Values |
| --- | --- |
| sandbox count | 10, 100, 1,000 |
| concurrent mutations | 1, 10, 50, 100 |
| operation mix | create, renew, exec, pause, resume, fork |
| audit retention | disabled, 1,000, 100,000 records |
| payload | inline result, artifact reference |

Each run records command commit p50/p95, serialization bytes, PostgreSQL WAL
bytes, CPU, connection wait time, revision conflicts, and lease-sweeper
latency. The current store is the control group. A normalized store is kept
only when it reduces long-tail latency and preserves idempotency, fencing,
lease, fork, and audit tests.

The repeatable local storage and in-memory control baseline is available through
`scripts/local-bench.sh`. It writes raw logs and JSONL results under
`target/evidence/local-baseline` by default. The benchmark is intentionally
small enough to run in pull-request development and does not claim KVM or
remote-object-store performance.

The first local baseline completed with 16 CAS iterations per payload, 2,000
in-memory control creates, and a 256 MiB checkpoint matrix. The memory control
workload measured about 694 creates per second in the latest run. The
checkpoint matrix recorded roughly 123--130 ms incremental p95 for the tested
chunk sizes in `target/evidence/local-baseline-final`. Earlier local runs
varied with filesystem cache state, so the JSONL evidence is the source of
truth and these values are regression signals rather than cloud latency
estimates.

The chunk A/B did not produce a statistically meaningful winner between 64 KiB
and 4 MiB on the development filesystem. The compression A/B reduced a 16 MiB
zero-filled object to 530 bytes and kept a high-entropy object at its raw size.
The current decision is to retain the 2 MiB chunk default and adaptive zstd
transport until the remote-object-store lane produces a measurable difference.

The first disposable PostgreSQL 17 run used 500 sequential create-shaped
transactions and a 256-byte audit payload. The single-row JSONB control had a
3.658 ms p50 and 6.117 ms p95, while the normalized transaction had a 1.679 ms
p50 and 1.797 ms p95. The JSONB path serialized 82.9 MB cumulatively as the
state document grew. The normalized path serialized 162 KB of row payloads.
This is a schema experiment with one client and no contention. It is evidence
for reducing the global serialization tax, not a production throughput claim.

The first low-cost GKE run also showed that control-plane availability is part
of the storage experiment. The original single-threaded HTTP loop allowed a
durable checkpoint request to block the liveness probe, and Kubernetes restarted
the control Pod. The server now handles connections on worker threads and
answers `/healthz` independently of the durable-state mutex. The follow-up
GKE run completed the same lifecycle with no control restart. This is a
transport and scheduling fix that preserves the existing state-machine and
durability semantics, so it is accepted before comparing normalized SQL rows.

The two-node follow-up also validates the storage boundary after the
cross-filesystem fix. The first two-node run failed because compressed restore
decompressed into `/tmp` and renamed into the node PVC, which returned `EXDEV`.
The restore path now stages the decompressed file beside its destination. A
Linux-capable regression test uses `/dev/shm` when available, and the same test
passed between two real macOS filesystems. The corrected image completed the
cross-node marker and fork checks in `target/evidence/gke-opt-2b`.

The single-worker native-GCS plus externally managed Cloud SQL PostgreSQL 17
lane (`db-f1-micro`, `ENCRYPTED_ONLY`, `GOOGLE_MANAGED_CAS_CA`,
`sslmode=verify-ca` with mounted `MABOX_DATABASE_CA_FILE` via
`storage.databaseCaSecret`) also completed end to end with zero in-cluster
database or object-store Pods. The control server persisted 98 store revisions
(2 sandboxes, 12 operations, 22 audit events, 11,097 serialized JSONB bytes)
into Cloud SQL while the worker published 9 durable artifacts (40.82 MiB) to
native GCS over GKE Workload Identity and verified the `mabox-e2e` marker after
fork restore. Evidence is under `target/evidence/gke-gcs-external-pg`.

## Low-cost GCP validation

The cloud lane is intentionally small:

1. One GKE Standard nested-KVM worker with the existing 256 MiB workload,
   native GCS, and an externally managed PostgreSQL instance.
2. Two to four workers with at most 100 to 500 sandboxes for concurrency and
   cross-node restore.
3. A 1,000 to 10,000 sandbox long-running service test remains deferred until
   the local and small GKE experiments show a clear benefit.

The cloud lane records the same control-plane metrics plus GCS request count,
uploaded bytes, node-local cache hits, checkpoint phase timings, restore first
command latency, and cross-node restore latency.

## Invariants

- The durable checkpoint visibility point remains the committed manifest.
- A retry with the same tenant-scoped idempotency key returns the original
  operation.
- A stale revision or fence token cannot mutate a sandbox.
- Autopause and lease renewal use indexed time columns in the normalized store.
- GC rebuilds derived storage references before sweeping.
- The normalized schema does not store immutable blob contents.

## Rejected shortcuts

Replacing PostgreSQL with a larger JSONB column only postpones the global
revision and serialization bottleneck. Moving CAS chunks or execution output
into relational rows increases WAL and backup volume without improving restore
latency. A control-plane schema change will not be accepted as a fix for the
node-side `remote_publish`, rootfs import, or memory materialization phases.

## References

- [ControlStore and current PostgresStore](../../crates/mabox-control/src/lib.rs)
- [Incremental checkpoint baseline](ADR-007-incremental-memory-baseline.md)
- [Shared lazy-memory fast path](ADR-008-shared-template-lazy-memory-fast-path.md)
