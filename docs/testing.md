# Testing

The default workspace checks do not require a hypervisor. They cover lifecycle state transitions, protocol framing, Firecracker API request serialization, vsock handshake behavior, streaming guest-agent command execution and native binary filesystem RPCs (`ReadFile`/`WriteFile`/`StatPath`/`ListDir`), block-level incremental disk diffs, automatic memory layer compaction, packed incremental memory diffs, zero-lock `MemorySnapshotView`, `mabox-uffd` page-fault batching / `EEXIST` retry / `UFFD_EVENT_REMOVE` (`MADV_DONTNEED`) zero-page semantics, zero-lock `mabox-proxy` egress allowlisting / TLS MITM placeholder secret injection / SSRF & cross-host exfiltration defense, and per-workload `RuntimeProfile` trimming.
The hard correctness & chaos oracle (`crates/mabox-node/tests/kernel_vmm_oracle.rs`) runs offline as part of `cargo test`, validating 5-generation packed memory diffs + 2-region UFFD memory equivalence bit-for-bit, explicit zero-page overwrites, `virtio-balloon` `UFFD_EVENT_REMOVE` non-resurrection, 5-generation block-level incremental disk diffs + automatic memory layer compaction bit-for-bit, built-in `vsock` TLS MITM secret injection + cross-host exfil & SSRF `403` defense, streaming `exec` timeout/env + native binary FS RPC round-trips, per-profile VMM/Golden-Snapshot API dispatch, zero-copy read-only CAS immutability on `destroy()`, and fail-closed `CorruptBlob` handling.
The zero-dependency TypeScript SDK test suite (`sdk/ts/test/sdk.test.ts`) runs on Node 22+ via `node --test sdk/ts/test/sdk.test.ts`.
They also exercise the object-store contract with a filesystem-backed remote,
including blob verification, manifest publication, and restoring into a fresh
node-local cache.

The native daemon and node-agent binaries are compiled by the workspace checks.
Their real runtime path still requires Linux KVM and the Firecracker artifacts
listed below. Run `cargo run -p mabox-node --bin mabox-node-agent -- preflight`
on a worker to verify the mandatory host capability before starting a node.

## Storage throughput benchmark

The storage benchmark reports local CAS write throughput and resolve throughput.
It uses the system temporary directory by default. Set `MABOX_BENCH_ROOT` to
place the generated benchmark directory on an external disk or node-local NVMe.
The generated directory is removed after the run.

```bash
MABOX_BENCH_ROOT=/mnt/nvme/mabox-bench \
MABOX_BENCH_ITERATIONS=256 \
cargo bench -p mabox-storage --bench throughput
```

Keep the payload size and iteration count fixed when comparing storage classes.
The benchmark measures the node-local CAS path. Remote object-store latency and
bandwidth require a separate GCS or S3 workload with the same artifact sizes.

## Repeatable local optimization lane

Run the full inexpensive matrix with `scripts/local-bench.sh`. It records raw
logs and JSONL evidence under `target/evidence/local-baseline` by default. The
lane covers local CAS, in-memory control mutations, checkpoint chunk sizes,
adaptive compression, and the PostgreSQL control-schema A/B. The PostgreSQL
record is marked `skipped` when `MABOX_DATABASE_URL` is unset.

```bash
MABOX_LOCAL_EVIDENCE_DIR=target/evidence/local-baseline \
MABOX_LOCAL_CHECKPOINT_ITERATIONS=5 \
scripts/local-bench.sh
```

To run the control-schema and `ControlPlane` store comparison against a
disposable or development PostgreSQL endpoint, provide the same DSN accepted by
the control server. The benchmark uses temporary tables and an isolated,
auto-dropped benchmark schema so it does not modify application tables.

```bash
MABOX_DATABASE_URL='postgresql://localhost/mabox' \
MABOX_DB_BENCH_ITERATIONS=500 \
cargo bench -p mabox-control --bench postgres
```

The benchmark emits three JSON records: `postgres-control-schema` (raw
single-row JSONB vs. normalized SQL transactions),
`control-plane-postgres-store` (end-to-end `ControlPlane<PostgresStore>` vs.
`ControlPlane<NormalizedPostgresStore>`, reporting `create`, `renew_lease`,
`get`, and `autopause_due` p50/p95 latencies plus PostgreSQL WAL and relation
bytes), and `control-plane-postgres-parallel-8t` (8-thread concurrent lock-free
creates reporting throughput, p50/p95 latency, and optimistic conflict count).

To verify full lifecycle parity, 8-thread zero-conflict parallel creates,
same-sandbox CAS races, concurrent idempotent replay races, MVCC tuple-level
delta writes, partial autopause index usage, `UNLOGGED` heartbeats, hard-TTL
lease reclamation, bounded zero-lock CTE history pruning, and
JSONB-to-normalized migration against a disposable PostgreSQL instance (each
test creates an isolated schema automatically):

```bash
MABOX_DATABASE_URL='postgresql://localhost/mabox?sslmode=disable' \
cargo test -p mabox-control --test normalized_postgres -- --ignored --nocapture
```

Offline embedded LSM-tree tests (`crates/mabox-control/tests/lsm_store.rs`) run
as part of `cargo test` with no external service, covering full lifecycle
parity, disk reopen crash recovery, 8-thread lock-free concurrency, binary
`MessagePack` + legacy JSON dual-decoding, hard-TTL lease reclamation, bounded
RAM+disk history pruning, and `LsmDurability::SyncData` lock-free group commit.
Control-plane local throughput (`MemoryStore`, `FileStore`, and `LsmStore`
single-thread, 8-thread buffered, and 8-thread `SyncData` group commit) is
measured with:

```bash
cargo bench -p mabox-control --bench throughput
```

Storage checkpoint and CoW reflink restore latency (`local-checkpoint` and
`local-restore`, 256 MiB memory / 2 MiB dirty) are measured with:

```bash
cargo bench -p mabox-storage --bench checkpoint
```

The real runtime test requires a Linux host with `/dev/kvm`, a Firecracker binary, a guest kernel, and a rootfs that starts the mabox guest agent on vsock port 1024. The preflight also verifies that the state directory is writable and records SHA-256 fingerprints for every runtime artifact.

```bash
export MABOX_FIRECRACKER_BIN=/opt/firecracker/firecracker
export MABOX_KERNEL_IMAGE=/opt/mabox/vmlinux
export MABOX_ROOTFS=/opt/mabox/rootfs.ext4
export MABOX_TEST_STATE_DIR=/var/lib/mabox/test-state

scripts/kvm-preflight.sh
scripts/ci.sh integration
```

`scripts/ci.sh integration` runs the same preflight, then executes the ignored
vertical-slice test. It writes `target/evidence/kvm-preflight.json`,
`target/evidence/firecracker-e2e.json`, and the raw logs. The test records create,
exec, pause, resume, fresh-process restore, and destroy latency. It also checks
that a host-only marker is not visible inside the guest and that a background
guest process survives both in-process resume and fresh-process restore. The
same guest image and host class should be used when comparing revisions.

The test is intentionally explicit about its privileged requirements. A missing
KVM device or Firecracker artifact is a test-environment error and never
triggers a weaker runtime fallback. The manual GitHub Actions lane uploads the
evidence directory even when the test fails after preflight.

## GKE cloud profile

The GKE lane is an explicit opt-in because it creates a billable cluster. It
requires published control, node-agent, and artifact images:

```bash
export MABOX_GCP_PROJECT=example-project
export MABOX_CONTROL_IMAGE_REPOSITORY=us-central1-docker.pkg.dev/example-project/mabox/control-server
export MABOX_NODE_IMAGE_REPOSITORY=us-central1-docker.pkg.dev/example-project/mabox/node-agent
export MABOX_ARTIFACT_IMAGE_REPOSITORY=us-central1-docker.pkg.dev/example-project/mabox/runtime-artifacts
export MABOX_OBJECT_STORE_ENDPOINT=https://s3.example.invalid/mabox
export MABOX_OBJECT_STORE_PROVIDER=s3
export MABOX_OBJECT_STORE_CREDENTIALS_SECRET=mabox-object-store
scripts/gke-e2e.sh
```

For a direct GCS-backed run, set `MABOX_USE_IN_CLUSTER_OBJECT_STORE=false`,
`MABOX_OBJECT_STORE_ENDPOINT=https://storage.googleapis.com`,
`MABOX_OBJECT_STORE_PROVIDER=gcs`, and the GCS bucket. The native adapter uses
Application Default Credentials, so a GKE Workload Identity binding is
preferred. Pass the GCP service account email as `MABOX_GCS_SERVICE_ACCOUNT`
so the script annotates the chart ServiceAccount. Grant that identity object
access to the bucket before starting the run. No HMAC credentials or
object-store Secret is needed.

For S3 or OSS, when the named Secret does not already exist, set the
`MABOX_OBJECT_STORE_*` credential environment variables instead and the script
creates a temporary Secret in the test namespace. The GitHub workflow accepts
the same values through repository secrets. Native GCS uses the pod identity
and skips this Secret.

To pair native GCS with an externally managed PostgreSQL instance, disable the
temporary in-cluster StatefulSet with `MABOX_USE_IN_CLUSTER_POSTGRESQL=false`.
Provide `MABOX_DATABASE_DSN` for the run and the script creates a
namespace-scoped Secret containing the DSN and the ephemeral control tokens.
The DSN is not passed through Helm values or written to the evidence files.
For a pre-created Secret, set `MABOX_DATABASE_CREDENTIALS_SECRET` instead. The
Secret must contain `database-dsn`,
`node-registration-token`, and `control-api-token`. The two database inputs
are mutually exclusive. When the managed PostgreSQL endpoint uses a private CA
(such as Cloud SQL with `verify-ca` or `verify-full`), also pass
`MABOX_DATABASE_CA_FILE` (or a pre-created `MABOX_DATABASE_CA_SECRET`) so the
chart mounts `MABOX_DATABASE_CA_FILE` into the control Pod.

The script creates a nested-virtualization GKE Standard cluster,
labels the worker for the cloud profile, provisions the artifact image, and
exercises create, assign, Firecracker boot, native guest `exec`, lease renewal,
memory-and-disk pause, resume, autopause detection and grace-window reconciliation,
audit retrieval, metadata fork with restore on the worker, cross-node recovery,
and destroy. By default (`MABOX_UFFD_LAZY_MEMORY=true`, `MABOX_E2E_ORACLE=true`),
the run also verifies `GET /v1/profiles`, exercises built-in `mabox-uffd`
lazy-memory restore across repeated incremental pause/resume cycles, and runs
an in-guest correctness oracle covering kernel capability probing, 4 MiB RAM +
1 MiB ext4 checksum verification, explicit 64 KiB zero-page overwrites across
diffs, and parent/child copy-on-write fork isolation. The default in-cluster S3-compatible fixture is S3Mock. Set
`MABOX_OBJECT_STORE_IMAGE_REPOSITORY` and `MABOX_OBJECT_STORE_IMAGE_TAG` to
use another fixture image. It deletes the release, namespace, and cluster on exit unless
`MABOX_GKE_KEEP_RESOURCES=true` is set. Evidence is written below
`target/evidence/gke/`.

Every cluster created by the E2E script carries a three-hour expiry label by
default. The normal exit trap deletes it immediately. The TTL is a backstop
for an interrupted terminal or lost local process.

Install the macOS launchd sweep once on a development machine. It checks every
15 minutes and deletes only clusters carrying both Mabox management and an
expired TTL label.

```bash
MABOX_GCP_PROJECT=example-project scripts/install-gke-ttl-cleanup.sh
```

Set `MABOX_GKE_MAX_LIFETIME_MINUTES` to change the per-run expiry window.
