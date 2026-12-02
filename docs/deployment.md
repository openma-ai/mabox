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

The cloud storage contract is mandatory for the cloud profile. Set
`storage.backend=object` and provide `storage.objectStore.provider` (`gcs`, `s3`,
or `oss`), an endpoint, bucket, and region. The `gcs` provider uses the native
Google Cloud Rust client with Application Default Credentials. In GKE, bind the
chart ServiceAccount to a Google service account with Workload Identity and
grant that identity access to the bucket. Credentials may come from a dedicated
`storage.objectStore.credentialsSecret` with keys configured by
`accessKeyIdKey`, `secretAccessKeyKey`, and `sessionTokenKey`. The node image includes a synchronous S3-compatible adapter for S3,
OSS, and MinIO endpoints. Those providers use the configured access and secret
keys or an AWS-compatible credential chain. Access and secret keys must be
supplied together. A `file://` endpoint remains available for shared-filesystem
migration tests.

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

## Validation

```bash
scripts/ci.sh helm
```

The command lints and renders the single-node and cloud profiles, checks the
KVM preflight contract, and runs kubeconform when it is installed. The real
Firecracker lifecycle test still requires Linux KVM, a Firecracker binary, a
guest kernel, and a guest rootfs. Run it with `scripts/ci.sh integration` in a
trusted Linux lane.
