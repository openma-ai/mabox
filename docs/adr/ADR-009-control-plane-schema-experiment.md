# ADR-009 Control-plane storage experiment

## Status

Accepted as opt-in (`MABOX_DATABASE_SCHEMA=normalized` / Helm
`storage.databaseSchema=normalized`). `PostgresStore` (`jsonb`) remains the
default for backwards compatibility until cloud soak runs promote the
normalized schema to default. Both implementations share the same
`ControlStore` trait and `ControlPlane` HTTP protocol.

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

## Implemented normalized store and PostgreSQL 17 evaluation

`NormalizedPostgresStore` (`crates/mabox-control/src/normalized_postgres.rs`)
implements `ControlStore` behind backwards-compatible defaulted delta and
indexed-read hooks (`commit`, `get_sandbox`, `autopause_due`, `audit_events`,
`pending_node_commands`, `pending_node_execs`, `get_operation`, and
`check_ready`). State is stored across eight tables (`mabox_control_meta`,
`mabox_sandboxes`, `mabox_operations`, `mabox_idempotency_keys`, `mabox_nodes`,
`mabox_exec_requests`, `mabox_exec_results` with `BYTEA` stdout/stderr, and
`mabox_audit_events`):

- **Cold-start DDL safety**: schema initialization is serialized with
  `pg_advisory_xact_lock(hashtext('mabox_control_normalized_schema_v1'))` so
  parallel replica startups never collide on PostgreSQL's
  `pg_type_typname_nsp_index` catalog constraint.
- **Optimistic delta commits**: `commit(before, after)` checks and updates
  `mabox_control_meta` (`WHERE id = 1 AND revision = $before`) and writes only
  changed/inserted/deleted rows inside one transaction.
- **Linearizable snapshot reuse**: `load()` validates `(revision, next_sequence,
  xmin::text)` against `mabox_control_meta` on every call; on any concurrent
  writer or out-of-band update, `xmin` changes and triggers a full
  `REPEATABLE READ READ ONLY` reload across all tables.
- **Indexed hot read paths**: `get`, `autopause_due` (using partial index
  `idx_mabox_sandboxes_autopause_due` on `autopause_due_at_unix_ms`),
  `pending_node_commands`, `pending_node_execs` (using partial index
  `idx_mabox_operations_running`), `get_operation`, `audit_events`, and
  `/readyz` query PostgreSQL directly without deserializing full state.

Live PostgreSQL 17 integration tests (`crates/mabox-control/tests/normalized_postgres.rs`)
verified full lifecycle parity against `MemoryStore` (including binary `BYTEA`
exec output, autopause reconciliation, fork/restore, node restart fail-closed,
and cold-start reload), 4-thread parallel contention (40 creates committed with
42 optimistic conflicts cleanly retried), MVCC `xmin` proof that single-sandbox
lease renewal touches exactly 1 of 50 sandbox rows and 0 rows in other tables,
`EXPLAIN` verification of `idx_mabox_sandboxes_autopause_due`, and JSONB-to-
normalized migration via `save()`.

End-to-end `ControlPlane<PostgresStore>` vs.
`ControlPlane<NormalizedPostgresStore>` benchmarks on local PostgreSQL 17.12
(`cargo bench -p mabox-control --bench postgres`):

| Scale | Metric | JSONB (`PostgresStore`) | Normalized (`NormalizedPostgresStore`) | Improvement |
| --- | --- | ---: | ---: | ---: |
| N = 200 | `create` p50 / p95 (ms) | 17.66 / 21.83 | 2.88 / 3.11 | 6.1x / 7.0x |
| N = 200 | `renew_lease` p50 / p95 (ms) | 23.10 / 27.19 | 1.87 / 1.97 | 12.4x / 13.8x |
| N = 200 | `get` p50 / p95 (ms) | 9.91 / 11.51 | 0.38 / 0.42 | 26.1x / 27.5x |
| N = 200 | `autopause_due` p50 / p95 (ms) | 7.59 / 8.36 | 0.42 / 0.46 | 18.2x / 18.1x |
| N = 200 | WAL / relation bytes | 2.84 MiB / 1.76 MiB | 486 KiB / 600 KiB | 6.0x / 3.0x |
| N = 500 | `create` p50 / p95 (ms) | 22.94 / 29.60 | 3.10 / 3.37 | 7.4x / 8.8x |
| N = 500 | `renew_lease` p50 / p95 (ms) | 25.82 / 28.73 | 2.24 / 2.35 | 11.5x / 12.2x |
| N = 500 | `get` p50 / p95 (ms) | 11.92 / 13.42 | 0.38 / 0.43 | 31.4x / 31.3x |
| N = 500 | `autopause_due` p50 / p95 (ms) | 12.56 / 13.43 | 0.42 / 0.45 | 30.0x / 30.1x |
| N = 500 | WAL / relation bytes | 10.38 MiB / 9.90 MiB | 1.07 MiB / 1.03 MiB | 9.7x / 9.6x |

Note that the initial `NormalizedPostgresStore` iteration above still serialized
writes through `mabox_control_meta.revision` under a process-local `Mutex`.

## Lock-free control plane, pooled async PG17, and embedded LSM store

A follow-up zero-lock optimization pass eliminated every `Mutex`, `RwLock`,
`Condvar`, `FOR UPDATE`, `FOR SHARE`, and `pg_advisory_xact_lock` across
`mabox-control` and `mabox-control-server`:

1. **`ControlPlane` and `MemoryStore` (`crates/mabox-control/src/lib.rs`)**:
   Added O(1) secondary indexes (`MemoryIndexes`), zero-clone in-place state
   mutation, O(1) explicit operation audit appends (removing O(N^2) diffs), and
   11 object-safe `ControlStore::try_*` fast-path hooks. `memory-control-create`
   (2,000 creates) improved from `746.21 ops/s` (`2.680 s`) to
   `338,589--461,445 ops/s` (`4.3--5.9 ms`, 454x--618x).
2. **Lock-free async `NormalizedPostgresStore` (`normalized_postgres.rs`,
   `normalized_ops.rs`)**: Replaced the single `Mutex<ConnectionState>` and hot
   `mabox_control_meta` lock with `deadpool-postgres` + `tokio-postgres`
   (default pool size `32`), per-connection `prepare_cached` statements, three
   lock-free sequences (`mabox_control_seq`, `mabox_order_seq`,
   `mabox_revision_seq`), catalog-checked DDL race retries (no advisory lock),
   and row-level optimistic SQL CAS (`WHERE ... AND revision = $expected`).
3. **Lock-free embedded LSM-tree store (`LsmStore`, `lsm_store.rs`)**: Added a
   pure-Rust, RocksDB-class embedded store (`MABOX_DATABASE_SCHEMA=lsm|rocksdb`)
   combining 8 isolated `fjall` v3 LSM keyspaces (shared WAL, atomic cross-
   keyspace `WriteBatch`, LZ4 compression) with lock-free `papaya::HashMap`
   in-memory indexes and two-phase atomic idempotency slots.
4. **Lock-free `tokio` + `hyper` 1.x HTTP server (`mabox-control-server.rs`)**:
   Replaced `Arc<Mutex<ControlServer>>` and the 1-byte blocking reader with a
   concurrent HTTP/1.1 keep-alive server dispatching directly to
   `NormalizedPostgresStore` async methods and lock-free `LsmStore`, while
   legacy `FileStore`/`PostgresStore` run behind a lock-free bounded
   `tokio::sync::mpsc` channel.

Measured local PostgreSQL 17 and embedded LSM-tree results (release profile):

| Scale / Store | Metric | Legacy Baseline | Lock-Free After | Speedup |
| --- | --- | ---: | ---: | ---: |
| PG 17 N = 200 | `create` p50 / p95 (ms) | 19.67 / 28.74 | 1.89 / 2.15 | 10.4x / 13.4x |
| PG 17 N = 200 | `renew_lease` p50 / p95 (ms) | 19.29 / 31.76 | 1.14 / 1.25 | 16.9x / 25.5x |
| PG 17 N = 200 | `get` p50 / p95 (ms) | 7.90 / 9.37 | 0.20 / 0.23 | 39.5x / 41.1x |
| PG 17 N = 200 | `autopause_due` p50 / p95 (ms) | 11.35 / 15.56 | 0.19 / 0.23 | 59.4x / 67.4x |
| PG 17 N = 500 | `create` p50 / p95 (ms) | 21.18 / 26.26 | 2.03 / 2.18 | 10.5x / 12.0x |
| PG 17 N = 500 | `renew_lease` p50 / p95 (ms) | 25.51 / 28.77 | 1.26 / 1.36 | 20.2x / 21.1x |
| PG 17 N = 500 | `get` p50 / p95 (ms) | 12.36 / 13.41 | 0.20 / 0.24 | 60.9x / 57.1x |
| PG 17 N = 500 | `autopause_due` p50 / p95 (ms) | 12.10 / 15.26 | 0.21 / 0.23 | 58.7x / 65.5x |
| PG 17 N = 500 | WAL / relation bytes | 10.86 MiB / 9.83 MiB | 940 KiB / 1.01 MiB | 11.8x / 9.8x |
| PG 17 8-thread | Parallel creates (`N = 496`) | 42 conflicts @ 4t | 2,624.39 ops/s, p95 3.26 ms, 0 conflicts | 0 conflicts |
| Local durable | `FileStore` vs `LsmStore` create | 114.84 ops/s | 61,279.05 ops/s (8t: 58,210 ops/s) | 533.6x |
| Local durable | `LsmStore` point `get` | N/A | 2,499,609.44 ops/s (0.4 us) | wait-free |

## Wave 2: 1-RTT atomic CTEs, binary LSM + group commit, and zero-allocation JSON

A follow-up lock-free pass eliminated remaining per-request round-trips, hot-key
writes, and intermediate JSON allocations:

1. **1-RTT PostgreSQL Data-Modifying CTEs (`crates/mabox-control/src/normalized_ops.rs`)**:
   Collapsed all hot control-plane mutations (`create_with_policy`, `renew_lease`,
   `heartbeat`, `assign_node`, `restore`, `request_node_command`,
   `apply_node_event`, `exec`, `apply_node_exec_result`, `fork`, `record_audit`,
   and `reconcile_node_restart`) from 4–9 SQL round-trips (including `BEGIN` /
   `COMMIT`) into single-statement atomic `WITH ... AS MATERIALIZED (...)` CTEs
   using `prepare_cached`. Sequence advancement is gated on mutation predicates
   so replays and conflicts never waste sequence numbers, and unique-constraint
   violations roll back the implicit statement atomically.
2. **Accelerated `LsmStore` (`crates/mabox-control/src/lsm_store.rs`)**:
   Replaced internal JSON record encoding with compact `MessagePack`
   (`rmp-serde`, magic byte `0x01`, transparent legacy JSON decode fallback),
   removed the global `META_KEY` write from every hot-path `commit_batch()`
   (written on `flush()`, `save()`, `commit()`, and `Drop`, with crash-safe
   recovery from persisted records), and added a lock-free group-commit
   flusher (`tokio::sync::mpsc::unbounded_channel` + `AtomicU8`/`thread::park`)
   coalescing concurrent `SyncData` / `SyncAll` `db.persist()` barriers.
3. **Zero-intermediate-allocation HTTP JSON (`mabox-control-server`) & `mabox-daemon` LSM**:
   Replaced `serde_json::Value` response trees with borrowed `#[derive(Serialize)]`
   view structs and static `Bytes::from_static` health/ready/accepted responses;
   enabled `MABOX_DAEMON_STORE=lsm|rocksdb|file` in `mabox-daemon`.

Measured Wave 1 vs. Wave 2 release benchmarks (live PostgreSQL 17 and local LSM):

| Scale / Store | Metric | Wave 1 Lock-Free | Wave 2 Optimized | Gain (vs Wave 1 / vs Legacy) |
| --- | --- | ---: | ---: | ---: |
| PG 17 N = 200 | `create` p50 / p95 (ms) | 1.89 / 2.15 | 0.41 / 0.52 | 4.6x / 4.1x (43.1x vs JSONB) |
| PG 17 N = 200 | `renew_lease` p50 / p95 (ms) | 1.14 / 1.25 | 0.33 / 0.38 | 3.4x / 3.3x (54.6x vs JSONB) |
| PG 17 N = 200 | 8-thread parallel creates | 2,430.14 ops/s | 7,374.00 ops/s (0 conflicts) | 3.03x |
| PG 17 N = 500 | `create` p50 / p95 (ms) | 2.03 / 2.18 | 0.68 / 0.97 | 3.0x / 2.3x (33.3x vs JSONB) |
| PG 17 N = 500 | `renew_lease` p50 / p95 (ms) | 1.26 / 1.36 | 0.53 / 0.63 | 2.4x / 2.2x (46.8x vs JSONB) |
| PG 17 N = 500 | 8-thread parallel creates (`N = 496`) | 2,624.39 ops/s | 6,529.48 ops/s (0 conflicts) | 2.49x |
| Local durable | `LsmStore` create (Buffered) | 61,279.05 ops/s | 70,552.44 ops/s | +15.1% (621x vs `FileStore`) |
| Local durable | `LsmStore` point `get` | 2,499,609.44 ops/s | 2,681,712.86 ops/s | +7.3% (0.37 us) |
| Local durable | `LsmStore` 8t `SyncData` group commit | N/A | 1,717.83 ops/s | ~7x vs per-op fsync |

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
- [NormalizedPostgresStore implementation](../../crates/mabox-control/src/normalized_postgres.rs)
- [Lock-free PostgreSQL operations](../../crates/mabox-control/src/normalized_ops.rs)
- [Lock-free embedded LSM store (`fjall` + `papaya`)](../../crates/mabox-control/src/lsm_store.rs)
- [Live PostgreSQL normalized store tests](../../crates/mabox-control/tests/normalized_postgres.rs)
- [Embedded LSM store tests](../../crates/mabox-control/tests/lsm_store.rs)
- [Incremental checkpoint baseline](ADR-007-incremental-memory-baseline.md)
- [Shared lazy-memory fast path](ADR-008-shared-template-lazy-memory-fast-path.md)
