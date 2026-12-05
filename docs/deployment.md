# Kubernetes deployment

The chart is a deployment adapter for the native mabox binaries. It does not
turn sandbox state into Kubernetes resources. The control plane remains the
source of lifecycle intent, while the node DaemonSet provides Firecracker
workers on labeled KVM nodes.

## Profiles

`values.single-node.yaml` runs `mabox-daemon` with a Unix socket and mounts the
host Firecracker artifacts and device files. It is a Linux/KVM profile for
development and migration from a single host. The chart does not download or
build a Firecracker binary, kernel, or guest rootfs. Place them under the
configured host path first. PostgreSQL and MinIO are disabled in this profile
because the native MVP uses FileStore and the local layer store.

`values.cloud.yaml` runs the control-only HTTP server and a node-agent
DaemonSet. Nodes must carry `mabox.io/kvm=true` and expose readable and writable
`/dev/kvm`. The default cloud values provision Firecracker, the guest kernel,
and rootfs from the immutable artifact image into a pod-local volume. The
validation profile also enables a single PVC-backed PostgreSQL StatefulSet. It
requires an explicit temporary password, node registration token, and control
API token when rendered. For production, set `storage.databaseDsn` or `storage.existingSecret`
to a managed PostgreSQL endpoint, set `postgresql.enabled=false`, and provide a
non-empty node registration token through the existing Secret. Set
`artifacts.mode=hostPath` only when every worker stages the same pinned files.
The `kvm-preflight` init container fails the pod before the worker can accept
work when the required device is missing.

Cloud create requests must use the chart-managed artifact rootfs path from
`artifacts.rootfsMountPath`, which defaults to `/rootfs.ext4`. The control
server and cloud-only worker reject arbitrary host absolute paths.

`values.control-only.yaml` deploys only the durable control metadata service.
Use a managed PostgreSQL endpoint for a multi-replica control deployment. The
in-cluster PostgreSQL manifest is a low-cost validation dependency, not the
recommended production database topology.

`values.cloud-strict-1to1.yaml` is an optional overlay layered on top of
`values.cloud.yaml` (`-f deploy/helm/mabox/values.cloud.yaml -f deploy/helm/mabox/values.cloud-strict-1to1.yaml`)
for dedicated 1:1 physical vCPU and memory allocation (`MABOX_CPU_OVERCOMMIT_RATIO=1.0`,
`MABOX_MEMORY_OVERCOMMIT_RATIO=1.0`), bin-packing scheduling
(`MABOX_SCHEDULER_STRATEGY=most_loaded`), chunked lazy UFFD memory restore
(`MABOX_CHUNKED_LAZY_MEMORY=true`), and XFS `reflink=1` Local SSD node storage
at `/mnt/disks/ssd0/mabox`.

## Install

```bash
helm upgrade --install mabox deploy/helm/mabox \
  --namespace mabox --create-namespace \
  -f deploy/helm/mabox/values.cloud.yaml \
  --set control.image.repository=ghcr.io/example/mabox-control-server \
  --set node.image.repository=ghcr.io/example/mabox-node-agent \
  --set postgresql.enabled=false \
  --set storage.objectStore.endpoint=https://storage.googleapis.com \
  --set-string storage.existingSecret=mabox-control-credentials
```

The image entries are placeholders. Build the images in
`deploy/images/README.md` and publish them to a registry reachable by the
cluster. Set `storage.existingSecret` to a pre-created Secret containing the
`database-dsn`, `node-registration-token`, and `control-api-token` keys. The
cloud profile rejects the chart's sentinel PostgreSQL password and empty
registration or API tokens. The object-store endpoint
is configured as `storage.objectStore.endpoint`, while object-store access
keys, when needed, belong in the dedicated
`storage.objectStore.credentialsSecret`.
Build and publish the runtime artifact image with
`deploy/images/Dockerfile.artifacts`, then pin `artifacts.image.digest` for a
repeatable rollout.

The cloud profile supports three artifact storage modes depending on your cluster infrastructure:

1. **Remote object storage (`storage.backend=object`, `provider=gcs|s3|oss`)**: Set `storage.objectStore.endpoint`, `bucket`, and `region`. The `gcs` provider uses the native Google Cloud Rust client with Application Default Credentials (Workload Identity in GKE). S3, OSS, and MinIO endpoints use `storage.objectStore.credentialsSecret` (or an AWS-compatible credential chain). Access and secret keys must be supplied together.
2. **OSS-free shared POSIX filesystem (`storage.backend=object`, `provider=file`, `endpoint=file:///mnt/shared/mabox-cas`)**: Ideal for clusters with Lustre, CPFS, 3FS, JuiceFS, Weka, or high-speed NFS already mounted across workers. No object-store credentials or bucket are required. Workers hydrate immutable blobs via `FilesystemObjectStore::new_local_fast` (retaining `fsync` on `put`, skipping redundant `fsync` on local cache `get`) and serve chunked lazy UFFD restores via native `pread` (`get_range`) while keeping `MABOX_STATE_DIR` writable rootfs layers strictly on node-local NVMe (XFS `reflink=1`).
3. **OSS-free node-local storage (`storage.backend=local`)**: Runs multi-node clusters with zero external object-store credentials or shared mounts, using each worker's local NVMe CAS (best paired with pre-staged rootfs images, `MABOX_SHUTDOWN_CHECKPOINT=false` on disposable RL worker pools, and intra-cluster peer transfer).

### Allowlisted Pre-Built Rootfs Directories (`MABOX_ALLOWED_ROOTFS_DIRS`)

In addition to `artifacts.rootfsMountPath` (`/rootfs.ext4`), profile `rootfs_ref`, and `cas://<sha256>` templates, you can set `artifacts.allowedRootfsDirs` (rendered as `MABOX_ALLOWED_ROOTFS_DIRS=/mnt/shared/images,/artifacts/rootfs` on both control and node pods) to allow launching pre-built `.ext4` rootfs images directly from controlled local or shared POSIX directories without OCI rebuilds. Both the control plane and node agent reject relative paths, `..` traversal components, root `/`, and symlink escapes outside the canonical allowlisted directory tree.

### Generic Cross-FS CoW Block Backend (`mabox-ublk`) & RL Task-Sticky Batch Prewarm

When immutable `.ext4` rootfs images reside on a separate POSIX filesystem (e.g. Lustre, CPFS, 3FS, JuiceFS, NFS, or a secondary cold disk), `LayerStore` automatically selects the optimal writable clone backend via `WritableCloneBackend`:

1. **Same filesystem (`XFS`/`btrfs`/`APFS`)**: O(1) kernel `FICLONE` / `clonefile` reflink.
2. **Cross-filesystem + Linux `/dev/ublk-control`**: Zero-copy `mabox-ublk` read-write `CoW` block device (`UblkCowWritableCloneBackend`) serving clean reads via strictly read-only POSIX `pread` + bounded node-local `PosixBaseReadCache` and storing only modified 4 KiB blocks in a per-sandbox sparse NVMe `cow.overlay` (zero full-file copy, zero bytes written back to the shared POSIX mount, compact dirty-extent delta export on snapshot, clean device/overlay teardown on `destroy`).
3. **Fallback without `/dev/ublk-control`**: Atomically stages one read-only local copy under `<storage_root>/cross-fs-cache/` and O(1) reflinks per-sandbox disks locally.

For RL rollout orchestrators (GRPO / Best-of-N), set `policy.affinity_key` (or use allowlisted POSIX rootfs paths) to pack concurrent rollouts for the same `task_id` onto the same bounded-load CHBL Home node(s), and call `POST /v1/nodes/prewarm` before each training step to asynchronously pre-stage upcoming `template_id`, `cas://<sha256>`, or allowlisted POSIX `.ext4` batch items onto their CHBL Home nodes.

### Intra-Cluster Peer Artifact Transfer (`Local NVMe -> Peer -> Remote`)

Enable `node.peerTransfer.enabled=true` in Helm (or configure `MABOX_PEER_LISTEN_ADDR` / `MABOX_PEER_ADVERTISE_ADDR` directly on `mabox-node-agent`) to expose an authenticated read-only Peer CAS HTTP/HTTPS endpoint on each worker (`GET /v1/peer/blobs/{digest}` with full HTTP `Range` support, and `GET /v1/peer/manifests/{sandbox_id}/{checkpoint_id}`):

- **Authentication**: Enforces constant-time Bearer authentication via `MABOX_PEER_AUTH_TOKEN` (defaulting to `MABOX_NODE_REGISTRATION_TOKEN`) and/or native rustls mTLS (`MABOX_PEER_TLS_CERT_FILE`, `MABOX_PEER_TLS_KEY_FILE`, `MABOX_PEER_TLS_CLIENT_CA_FILE`). Unauthenticated requests are rejected with `401 Unauthorized`.
- **Control-plane `peer_hints`**: Workers report `peer_advertise_addr` alongside `cached_artifacts` on heartbeats. `mabox-control` attaches same-pool `peer_hints` to dispatched `Start` and `Restore` commands and permits cross-node same-pool restores/forks of `LocalOnly` checkpoints when a healthy peer holds the artifact.
- **3-tier fallback & integrity**: `PeerFallbackBackend` resolves blobs, manifests, and UFFD byte ranges in order: **Local NVMe CAS -> Intra-cluster Peer -> Optional Remote**. Every full blob and lazy memory chunk is SHA-256 verified before entering local CAS, single-flight coalescing deduplicates concurrent cold fetches on a host, and dead/corrupted/`429`-throttled peers fail over automatically to the next peer or remote store.
- **Host protection**: `MABOX_PEER_MAX_CONCURRENCY` (default `16`, returning `429 Too Many Requests` when saturated) and optional `MABOX_PEER_MAX_BANDWIDTH_MIB_S` protect live Firecracker sandboxes on the serving worker.

### Peer-Based Zero-OSS Live Migration & Graceful Drain

When `node.peerTransfer.enabled=true` is active across same-pool workers, `rebalance`, `defrag`, and planned/Spot node drains can migrate live sandboxes directly node-to-node with zero remote object-store PUTs:

- **Migration transport (`MABOX_MIGRATION_TRANSPORT` / `control.migrationTransport`)**: Supports `auto` (default: uses `peer` whenever both source and destination workers advertise `peer_advertise_addr` in the same pool, otherwise `remote`), `peer` (zero-OSS peer-only, skipping object-store parking), and `remote` (always routes via object storage). Can also be overridden per request via `migration_transport` in `POST /v1/nodes/rebalance` and `POST /v1/nodes/defrag`.
- **Two-phase fenced peer handshake**:
  1. Source node A pauses with `local_only_checkpoint=true` onto local NVMe, holding a bounded-TTL `MigrationPinLease` (zero OSS PUTs).
  2. Control plane dispatches a fenced `Restore` with monotonic `(generation, fence_token)` and `peer_hints=[A]` to target node B.
  3. Once B confirms `Running`, control plane records `migration.completed`, transfers `LocalOnly` checkpoint ownership to B, and sends a targeted `local_only` cleanup to release A's temporary migration pin.
  4. If B fails to restore, control plane automatically records `migration.rolled_back` and rolls back onto healthy source node A (or a durable remote fallback if configured) with bumped `(generation, fence_token)` so stale events from B are rejected with `StaleFence` (`409`).
- **Graceful peer drain (`MABOX_DRAIN_STRATEGY` / `node.drainStrategy`)**: Supports `peer` | `remote` | `destroy` (defaults to `remote` when `MABOX_SHUTDOWN_CHECKPOINT=true`, else `destroy`). With `MABOX_DRAIN_STRATEGY=peer`, a draining worker pauses durable sandboxes `LocalOnly`, reports `local_only_peer_handoff: true` to `POST /v1/node/emergency-checkpoint`, keeps its Peer CAS server alive while polling `POST /v1/node/handoff-status` until the target peer confirms eager full materialization and `Running` (within `MABOX_DRAIN_HANDOFF_TIMEOUT_SECS`, default `30`), and falls back to promoting the checkpoint to remote storage if configured and no healthy peer accepts within the grace window.

## Transport boundary

The cloud profile runs `serve-control`. The node-agent sends a heartbeat and
polls durable commands from `/v1/node/poll`, then posts `NodeEvent` results to
`/v1/event`. Guest `exec` results use `/v1/exec/event`. The Helm default uses
the namespace-qualified Service DNS name (`<service>.<namespace>.svc`) so the
worker does not depend on a pod DNS search list. The node transport resolves
the endpoint with a bounded timeout, tries every returned address, and retries
shortly during Service endpoint rollouts. Set `node.controlEndpoint` when a
gateway or external control plane is used. The current control HTTP path is
plain HTTP and the legacy `serve-tcp` listener is also plain TCP. Keep both on
a private network or put an authenticated mTLS gateway in front of them before
production exposure.

## Network policy

`networkPolicy.enabled` renders policies for control and node pods. Supply
`networkPolicy.controlIngress` and `networkPolicy.nodeIngress` with namespace
or pod selectors for the intended gateway and operator paths. The default
empty rules are permissive so a rendered profile remains usable in a test
cluster. They are not a production isolation policy.

## Runtime policy hooks

The control plane persists the requested network, Vault, and mount policy and
includes it in every node launch or restore command. The Firecracker worker
materializes a `policy.json` manifest in the sandbox state directory before it
starts or restores a VM. An enforcement adapter can be selected with these
environment variables:

- `MABOX_NETWORK_HOOK` for guest egress or ingress policy and an L7 proxy
- `MABOX_VAULT_HOOK` for injecting or mounting declared Vault references
- `MABOX_MOUNT_HOOK` for POSIX or OSS mounts

Each hook receives `MABOX_SANDBOX_ID`, `MABOX_SANDBOX_DIR`, and
`MABOX_POLICY_MANIFEST`. It also receives a JSON request on standard input
with `kind`, `sandbox`, `sandbox_dir`, `rootfs`, and `policy`. The hook runs on
the worker before Firecracker starts or restores. A required hook that is not
configured, cannot be started, or exits unsuccessfully fails the lifecycle
operation closed. The manifest remains in the sandbox directory as a
host-side audit artifact until the sandbox directory is removed.

Configure worker hook paths through `node.env` in the Helm values. The hook
executables and any required credentials or mounts must be supplied by the
worker image or its deployment adapter.

The MVP supplies this enforcement boundary and transport contract. Concrete
Pingora or eBPF networking, Vault provider, and POSIX/OSS mount adapters are
deployed separately and can evolve without changing the control-plane API.

## Cost-efficiency defaults and cloud presets

- **Normalized PostgreSQL default**: `storage.databaseSchema` defaults to
  `normalized` (`values.control-only.yaml` explicitly keeps `jsonb` for
  FileStore-only setups), and `values.cloud.yaml` disables the unused control
  PVC (`control.persistence.enabled: false`).
- **Right-sized pods, HPA, and Spot workers**: `values.yaml` sets explicit CPU
  and memory requests/limits for all containers, renders the control
  `PodDisruptionBudget` only when `replicas > 1` (or HPA `minReplicas > 1`),
  supports opt-in `control.autoscaling` (`autoscaling/v2`), and provides
  `node.spot.enabled: true` (preemptible/Spot tolerations and preferred
  affinity) paired with `node.terminationGracePeriodSeconds: 60` so
  `mabox-node-agent` catches `SIGTERM` and checkpoints active VMs before exit.
- **Node compute, storage, and polling efficiency**: `values.cloud.yaml` enables
  `MABOX_EVICT_ON_PAUSE=true`, `MABOX_INCREMENTAL_SNAPSHOTS=true`,
  `MABOX_UFFD_LAZY_MEMORY=true` (built-in zero-lock `mabox-uffd` `userfaultfd`
  lazy-memory page server with `MABOX_UFFD_PREFETCH_PAGES`, default `16`, and
  automatic fallback to zero-copy read-only CAS `File` for Full snapshots or
  ephemeral coalesced `File` for layered snapshots),
  `MABOX_OBJECT_STORE_COMPRESSION_MIN_BYTES=4096`,
  `MABOX_CONTROL_IDLE_POLL_MAX_MS=5000`, and
  `MABOX_CONTROL_LONG_POLL_MS=25000`. Optional node env vars also tune zstd
  compression level (`MABOX_OBJECT_STORE_COMPRESSION_LEVEL`, default `3`),
  periodic local CAS GC (`MABOX_LOCAL_GC_INTERVAL_SECS`, default `600`), and
  Firecracker `virtio-balloon` memory reclamation (`MABOX_BALLOON_MIB`,
  `MABOX_FREE_PAGE_REPORTING`).
- **On-demand workload trimming profiles (`profilesJson`)**: Set `profilesJson`
  in Helm values to pass a shared `MABOX_PROFILES_JSON` overlay to both
  `mabox-control-server` (`GET /v1/profiles` + admission guardrails) and
  `mabox-node-agent` (per-profile kernel/rootfs/boot-args/dirty-tracking/balloon/
  UFFD/Golden-Snapshot execution).
- **Bucket lifecycle templates**: Apply `deploy/storage-lifecycle/gcs-lifecycle.json`
  or `deploy/storage-lifecycle/s3-lifecycle.json` to your artifact bucket (see
  `deploy/storage-lifecycle/README.md`) to expire interrupted multipart uploads
  and `staging/checkpoints/` prefixes and tier cold blobs automatically.

## GCP Machine Selection, Strict 1:1 Non-Overcommit, XFS CoW & GCS Best Practices

### GCP Machine Selection for Firecracker KVM Workers

Firecracker requires Linux `/dev/kvm` inside every worker node. On Google Cloud
Platform, choose an Intel machine family that supports nested virtualization
(with `--enable-nested-virtualization` on GCE / GKE node pools) or a bare-metal
Intel host:

| Machine Family | CPU Platform | vCPU : GiB RAM | KVM Mode | Recommended Role |
| --- | --- | --- | --- | --- |
| **`n4-highcpu`** (e.g. `n4-highcpu-8`) | Intel Emerald Rapids | **1 : 2** | Nested KVM | General 1:1 or mild-sponge worker; 1:2 ratio matches typical 1 vCPU / 1–2 GiB microVMs without paying for stranded RAM |
| **`n4d-highcpu`** (e.g. `n4d-highcpu-16`) | AMD EPYC Turin | **1 : 2** | Nested KVM | The GCP AMD L1 series supporting nested KVM (`kvm_amd`); broadens Spot fallback diversity |
| **`c3-highcpu`** / **`c3-highcpu-*-lssd`** | Intel Sapphire Rapids | **1 : 2** | Nested KVM | High-IPC + deep Spot discount (typically 64%–70% off); `-lssd` pairs native Titanium NVMe Local SSD with XFS `reflink=1` |
| **`n2`** / **`n2-highcpu`** | Intel Cascade / Ice Lake | 1 : 4 / **1 : 2** | Nested KVM | Broad regional availability with optional attachable NVMe Local SSDs |
| **`c3-standard-192-metal`** / **`c3d-standard-360-metal`** | Sapphire Rapids / EPYC Genoa (Bare Metal) | 1 : 4 | **Native KVM** | Zero nested-virtualization overhead, maximum microVM density, and lowest p99 VM-exit / resume latency |

> **Warning — Non-nested L1 families on GCP**: L1 VM families `c3d` (non-metal),
> `n2d`, `t2d`, `c4d`, `e2`, `t2a`, and `c4a` do **not** support nested KVM
> virtualization on Google Cloud (only Intel nested families, AMD `n4d`, and
> native `*-metal` bare-metal SKUs expose `/dev/kvm`). Set
> `MABOX_GCE_VALIDATE_MACHINE_TYPE=false` if Google enables nested KVM on newer
> families before a release updates the default allowlist.

### Strict 1:1 Non-Overcommit Helm Overlay

By default, `values.cloud.yaml` sets `MABOX_CPU_OVERCOMMIT_RATIO=4.0` and
`MABOX_MEMORY_OVERCOMMIT_RATIO=2.0` for maximum burst density on oversubscribed
nodes. For latency-sensitive or compute-bound workloads that require deterministic
1:1 vCPU and physical RAM isolation without noisy-neighbor CPU steal or balloon
reclamation, layer [`values.cloud-strict-1to1.yaml`](../deploy/helm/mabox/values.cloud-strict-1to1.yaml)
on top of `values.cloud.yaml`:

```bash
helm upgrade --install mabox deploy/helm/mabox \
  --namespace mabox --create-namespace \
  -f deploy/helm/mabox/values.cloud.yaml \
  -f deploy/helm/mabox/values.cloud-strict-1to1.yaml \
  --set postgresql.enabled=false \
  --set storage.objectStore.provider=gcs \
  --set storage.objectStore.endpoint=https://storage.googleapis.com \
  --set storage.objectStore.bucket=my-mabox-bucket \
  --set storage.objectStore.region=us-central1 \
  --set-string storage.existingSecret=mabox-control-credentials
```

Pairing strict 1:1 non-overcommit (`MABOX_CPU_OVERCOMMIT_RATIO=1.0`,
`MABOX_MEMORY_OVERCOMMIT_RATIO=1.0`) with 1:2 `highcpu` shapes (`n4-highcpu` or
`c3-highcpu`) eliminates paying for unused host RAM while keeping 512 MiB
reserved (`MABOX_MEMORY_RESERVE_MIB=512`) for the host kernel, kubelet, and
`mabox-node-agent`.

### XFS `reflink=1` (`FICLONE`) on Local SSD

`mabox-storage` clones immutable CAS rootfs and memory base layers into
per-sandbox writable files via Linux `FICLONE` (`reflink_copy::reflink_or_copy`).
To avoid falling back to full byte-for-byte file copies on `ext4` (which adds
tens to hundreds of milliseconds per launch and saturates disk write bandwidth),
format each worker's Local SSD (`/dev/nvme0n1` or
`/dev/disk/by-id/google-local-nvme-ssd-0`) as **XFS with `reflink=1`** and mount
it under the node state directory (`/mnt/disks/ssd0/mabox` in
`values.cloud-strict-1to1.yaml`, or `/var/lib/mabox` on standalone GCE workers):

```bash
mkfs.xfs -f -m reflink=1,crc=1 /dev/nvme0n1
mkdir -p /mnt/disks/ssd0/mabox
mount -t xfs -o defaults,noatime,discard /dev/nvme0n1 /mnt/disks/ssd0
xfs_info /mnt/disks/ssd0 | grep 'reflink=1'
```

- **XFS `reflink=1`**: single-digit millisecond O(1) extent-sharing CoW clone;
  only dirty blocks written by the guest allocate new SSD sectors.
- **`ext4` fallback**: lacks `FICLONE` support and copies the entire rootfs
  image on every launch/restore.
- **No Local SSD attached (e.g. `n4-highcpu` Hyperdisk)**: back the state
  directory with a sparse XFS `reflink=1` loopback image (automated by
  [`deploy/serverless/gce-worker-startup.sh`](../deploy/serverless/gce-worker-startup.sh))
  so `FICLONE` CoW remains active.

### Same-Region GCS, DirectPath / Private Google Access & Chunked Lazy UFFD

- **Same-region bucket**: Create the GCS artifact/checkpoint bucket as a
  single-region bucket in the **exact same region** as your KVM worker pool
  (for example `us-central1`). Intra-region GCE/GKE ↔ GCS traffic incurs **$0
  network egress fees** and achieves lowest round-trip latency.
- **DirectPath & Private Google Access**: Enable **Private Google Access** on
  worker subnets (`--enable-private-ip-google-access`) and allow DirectPath to
  `storage.googleapis.com` so worker nodes fetch and upload CAS blobs directly
  over Google's private backbone without routing through Cloud NAT (eliminating
  NAT per-GiB processing charges and NAT port exhaustion).
- **Chunked Range-GET Lazy UFFD (`MABOX_CHUNKED_LAZY_MEMORY=true`)**: Combined
  with `MABOX_UFFD_LAZY_MEMORY=true`, restoring a paused sandbox or cloning a
  Golden Snapshot fetches only the faulted guest-memory chunks from GCS via HTTP
  byte-range `GET` requests instead of downloading the full RAM image before VM
  resume. This cuts restore latency and trims redundant GCS reads on short-lived
  sandboxes.
- **Lifecycle policy**: Apply
  [`deploy/storage-lifecycle/gcs-lifecycle.json`](../deploy/storage-lifecycle/gcs-lifecycle.json)
  to expire orphaned `staging/checkpoints/` leases and incomplete multipart
  uploads after 1 day while tiering cold `blobs/sha256/` objects to Nearline and
  Coldline.

### Golden Snapshot Baking (`mabox-node-agent bake-golden`)

To launch fresh sandboxes in ~30–50ms instead of cold-booting a guest kernel,
pre-warm a template microVM and commit an immutable Golden Snapshot into the
shared GCS bucket:

```bash
mabox-node-agent bake-golden \
  --source-sandbox golden-default \
  --checkpoint-id v1 \
  --rootfs /rootfs.ext4 \
  --vcpu 1 \
  --memory-mib 512
```

Bind the committed snapshot (`"golden_snapshot": { "source_sandbox": "golden-default", "checkpoint_id": "v1" }`)
to a named profile in `MABOX_PROFILES_JSON` (`profilesJson` in Helm values). All
subsequent launches using that profile fast-clone via Firecracker snapshot load
+ XFS `FICLONE` + chunked lazy UFFD, falling back cleanly to cold boot if a
snapshot reference is missing.

### Bin-Packing & Fleet Defragmentation

- **`MABOX_SCHEDULER_STRATEGY=most_loaded` vs `dense_pack`**: `most_loaded`
  bin-packs within 1:1 physical comfort before spilling bursts; `dense_pack`
  packs active hosts up to their worker-advertised safe oversubscription ceiling
  (gated by live physical RAM pressure rather than 1:1 physical) so empty hosts
  drain immediately for scale-down.
- **Policy-Driven Density Modes & Cloud-Agnostic Worker Drivers**: Configure
  `MABOX_AUTOSCALER_OVERSUBSCRIPTION_MODE` (`strict` | `mild_sponge` |
  `high_density`) plus optional `MABOX_AUTOSCALER_BURST_IDLE_COOLDOWN_SECS` to
  switch between 1:1 comfort and physical-telemetry-driven high-density
  oversubscription without changing code. Select the underlying fleet driver via
  `MABOX_WORKER_DRIVER` (`auto` | `http` | `static` | `gce` | `none`): `http`
  integrates any cloud or bare-metal provider over a 3-endpoint REST webhook,
  `static` manages fixed bare-metal hosts, and `gce` calls Google Compute Engine
  natively over HTTPS REST (no `gcloud` CLI required in Cloud Run). On nodes,
  `MABOX_PREFER_SHARED_LOCAL_MEMORY=true` (default) maps local full/Golden
  Snapshots directly via `MAP_PRIVATE` OS page-cache sharing across microVMs,
  while cold nodes share one lock-free node-level `LazyChunkedMemory` cache per
  blob digest to coalesce remote Range-GETs across concurrent sandboxes.
- **`POST /v1/nodes/defrag`**: Triggers controlled fleet consolidation across
  underutilized workers (checkpointing and migrating/re-packing idle sandboxes
  onto denser comfort-zone hosts, skipping sandboxes with active in-flight execs
  by default) so fragmented clusters drain idle nodes cleanly for scale-down.
- **Controlled Mild Overcommit Sponge & Smooth Rebalance (`POST /v1/nodes/rebalance`)**:
  Workers report both physical 1:1 baseline (`physical_cpu` / `physical_memory_mib`)
  and mild overcommit ceiling (e.g., `MABOX_CPU_OVERCOMMIT_RATIO=1.5`,
  `MABOX_MEMORY_OVERCOMMIT_RATIO=1.35`) alongside live `host_memory_used_pct`
  and GCP Spot preemption notices (`MABOX_GCP_PREEMPTION_PROBE=true`). The
  scheduler strictly prefers nodes within their 1:1 comfort zone and only spills
  sudden bursts into the mild sponge zone (eliminating 20–40s worker boot waits).
  As soon as a burst worker registers, `POST /v1/nodes/rebalance` smoothly
  evacuates idle sandboxes back to 1:1 comfort (protecting active in-flight
  `exec` commands) with strict monotonic `(generation, fence_token)` fencing.
- **Embedded HA Control-Plane Autoscaler (`POST /v1/autoscaler/reconcile`)**:
  Set `MABOX_AUTOSCALER_ENABLED=true` on `mabox-control-server` (Cloud Run) plus
  a free-tier 1-minute Cloud Scheduler job to get zero-SPOF `0→N` and `1→N`
  autoscaling (with lock-free PG17/LSM CAS lease across multi-replica Cloud Run,
  mixed `c3-highcpu-4` seed + `n4-highcpu-8` burst tiers, Spot stockout fallback
  chains, and event-driven fast wake on `queue_if_unavailable: true` assigns or
  Spot preemption notices). Pre-bake custom GCE worker images via
  [`deploy/serverless/bake-worker-image.sh`](../deploy/serverless/bake-worker-image.sh)
  to cut cold worker boot to ~15–20s.

### Per-Second Tenant Metering (`GET /v1/metering/usage`)

Query `GET /v1/metering/usage` on `mabox-control-server` (authenticated with
`Authorization: Bearer <MABOX_CONTROL_API_TOKEN>`) to inspect per-second active
compute (vCPU-seconds, memory-MiB-seconds) and durable checkpoint/storage usage
broken down by tenant and optional time window:

```bash
curl -fsS \
  -H "Authorization: Bearer ${MABOX_CONTROL_API_TOKEN}" \
  "http://${CONTROL_HOST}:8080/v1/metering/usage?tenant=acme"
```

### K8s-Free `0→N` Serverless Pay-Per-Use Deployments

If you want true pay-per-use infrastructure without operating a Kubernetes
cluster or paying for idle GKE control-plane and node-pool overhead, use the
K8s-free deployment kit in
[`deploy/serverless/README.md`](../deploy/serverless/README.md). It pairs
`mabox-control-server` on Cloud Run (`minScale: 0`) and serverless PostgreSQL 17
with a `0→N` (or `1→N` warm-seed) GCE KVM worker fleet managed by
`mabox-autoscaler`.

### Multi-Pool Isolation & Active-Active Edge Ingress (`mabox-edge-proxy`)

`mabox` is strictly cloud-agnostic: a single control plane can manage isolated
worker pools spanning GCP (`GceWorkerDriver`), AWS/Hetzner/bare-metal
(`StaticPoolDriver`), and on-prem hosts (`MultiPoolAutoscaler`):

- **Pool-Scoped Isolation (`MABOX_NODE_POOL`)**: Every worker registers with its
  pool name (`default` if unset), and sandboxes inherit their pool on `fork`.
  Auto-scheduling, `assign`, `restore`, `rebalance`, `defrag`, and autoscaling
  fail closed across pool boundaries so checkpoints stay in each pool's
  same-region object store.
- **Zero-Lock Multiplexed Reverse-Tunnel Edge Proxy (`mabox-edge-proxy`)**:
  Workers require **zero public IP** and dial outbound to one or more pool-local
  edge proxies (`MABOX_EDGE_TUNNEL_ADDRS="edge-a:9443,edge-b:9443"` for
  Active-Active HA with zero Redis/state sync). Incoming HTTP/1.1, WebSocket,
  noVNC/KasmVNC, PTY, SSE, and raw TCP `CONNECT` streams traverse `MaboxMux`
  straight into the guest Firecracker `vsock:1026` ingress bridge (working even
  when the guest has full network egress blocked).
- **Strict Subdomain Isolation & Coalesced Auto-Resume**:
  `POST /v1/sandboxes/preview-url` mints HMAC-SHA256 preview URLs
  (`<port>-<sandbox>.<pool>.<domain>?mabox_token=...`). On first visit,
  `mabox-edge-proxy` upgrades to a **host-only `HttpOnly; SameSite=Lax`** cookie
  (no `Domain=` attribute, stripped before reaching the guest), coalesces
  concurrent requests hitting a `Paused` sandbox into a single `restore` call,
  and transparently re-routes after hot migrations. Workers report live ingress
  streams (`active_ingress_sandboxes`) so `rebalance` and `autopause` never
  interrupt active VNC/WebSocket/PTY sessions.

- **Zero-DB Data-Plane `exec`, `fs`, and Interactive `pty` (`/_mabox/agent/*`)**:
  When `@mabox/sdk` is configured with `edgeEndpoint`, `sandbox.exec()`,
  streaming NDJSON `exec/stream`, native `sandbox.fs.*`, and bidirectional
  WebSocket `GET /_mabox/agent/{sandbox}/pty` traverse `Edge -> MaboxMux -> vsock:1024`
  with **zero PostgreSQL writes** while strictly rejecting untrusted browser
  `mabox_preview` cookies and `scope="preview"` tokens (requiring either
  `MABOX_CONTROL_API_TOKEN` or a `scope="agent"` token from
  `POST /v1/sandboxes/agent-token`).
- **Dynamic `2→N→2` Edge Discovery & GCE `bulkInsert`**:
  Setting `MABOX_EDGE_ADVERTISE_TUNNEL_ADDR` registers `mabox-edge-proxy`
  replicas via `POST /v1/edge/heartbeat` (`mabox_edges` in PG17); workers receive
  pool-local `edge_tunnel_addrs` on `/v1/node/poll` and dynamically open/close
  tunnels without interrupting active sessions. Setting
  `MABOX_GCE_USE_BULK_INSERT=true` (default) scales burst GCE workers via native
  Compute Engine REST `instances/bulkInsert` with automatic multi-zone and
  Spot→On-Demand fallback.

## Native Release Management & Zero-Downtime K8s Rollouts (ADR-012)

See [ADR-012](adr/ADR-012-native-release-and-sla-architecture.md) for the full
dual-track live-upgrade architecture. The Helm chart embeds Day-1 release safety
across all three planes:

- **Expand-Contract Schema Hook (`migrations.enabled`)**: Renders a
  `pre-install,pre-upgrade` Helm hook Job (`templates/migration-job.yaml`) that
  runs `mabox-control-server migrate --apply` before new control pods roll out.
- **Control Plane (`templates/control-deployment.yaml`)**: Uses
  `RollingUpdate` (`maxUnavailable: 0`, `maxSurge: 1`), `terminationGracePeriodSeconds: 45`,
  a 5-second `preStop` delay, `/readyz` draining transitions (`503` on `SIGTERM`),
  and `MABOX_RELEASE_ID` release tagging (`release.id` in `values.yaml`).
- **Active-Active Edge Plane (`edge.enabled`)**: Deploys `mabox-edge-proxy`
  with `replicas >= 2`, `maxUnavailable: 0`, `PodDisruptionBudget` (`minAvailable: 1`),
  `terminationGracePeriodSeconds: 180`, and two-phase `/readyz=503` +
  `POST /v1/edge/{edge_id}/deregister` stream draining (`MABOX_EDGE_LB_DRAIN_DELAY_SECS`,
  `MABOX_EDGE_DRAIN_TIMEOUT_SECS`).
- **KVM Worker DaemonSet (`templates/node-daemonset.yaml`)**: Uses
  **`updateStrategy.type: OnDelete`** (never Kubernetes `RollingUpdate`, which
  would `SIGKILL` live Firecracker microVMs in the Pod cgroup).
  - **Track B (`SurgeAndDrain`)**: Use `mabox rollout` + `plan_k8s_rollout_sync`
    so `v_old` worker Pods are only deleted once `mabox-control` reports
    `lifecycle_state == "drained"` with `0` active sandboxes.
  - **Track A (`InPlaceReattach`)**: Enable `node.supervisor.enabled=true` to run
    the immutable PID-1 `mabox-node-supervisor` inside each worker Pod, executing
    SHA-256 verified `mabox-node-agent` hot swaps (`SIGUSR2` + `mabox-vm-shim`
    UDS reattach + side-by-side `MaboxMux` stream drain) inside the existing Pod
    cgroup with 0 ms VM pause.
  - **Cross-Release Snapshot Compatibility**: Configure `release.cpuTemplate`
    (`MABOX_CPU_TEMPLATE`, default `T2S` on Intel x86_64) and
    `MABOX_RUNTIME_SLOTS_DIR` so upgraded workers retain `[current, previous]`
    Firecracker/kernel slots for restoring older checkpoints.

## Validation

```bash
scripts/ci.sh helm
```

The command lints and renders the single-node and cloud profiles, checks the
KVM preflight contract, and runs kubeconform when it is installed. The real
Firecracker lifecycle test still requires Linux KVM, a Firecracker binary, a
guest kernel, and a guest rootfs. Run it with `scripts/ci.sh integration` in a
trusted Linux lane.
