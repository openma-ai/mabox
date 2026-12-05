# K8s-Free `0→N` Serverless Deployment Kit

Deploy `mabox` on Google Cloud Platform with **zero Kubernetes control-plane overhead** and true pay-per-use compute economics. When no sandboxes are active, the control plane scales to zero on Cloud Run and the KVM worker fleet can scale down to `0` (Tier A) or `1` Spot seed host (Tier B).

## Architecture Overview

```text
                       HTTPS / Internal Gateway
                                  │
                                  ▼
           ┌──────────────────────────────────────────────────────────┐
           │   Cloud Run: mabox-control-server                        │
           │   minScale: 0  maxScale: 10  (HTTP/1.1 + HTTPS)          │
           │   MABOX_DATABASE_SCHEMA=normalized                       │
           │   MABOX_SCHEDULER_STRATEGY=most_loaded (comfort-first)   │
           │   Embedded HA Autoscaler: POST /v1/autoscaler/reconcile  │
           └───────────┬──────────────────────────────┬───────────────┘
                       │                              │ GCE API (Spot + fallback)
                       ▼                              ▼
     ┌─────────────────────────┐  ┌────────────────────────────────────────┐
     │ Serverless PostgreSQL 17│  │ GCE KVM Worker Fleet (0→N)             │
     │ Neon / Supabase /       │  │ Seed: c3-highcpu-4 / Burst: n4-highcpu │
     │ Cloud SQL / AlloyDB     │  │ (--enable-nested-virt, Intel only)     │
     │ + lock-free CAS lease   │  │ • 1.5x CPU / 1.35x RAM mild sponge     │
     └─────────────────────────┘  │ • Idle-first /v1/nodes/rebalance       │
                                  │ • XFS reflink=1 FICLONE + Lazy UFFD    │
                                  │ • Preemption probe + 60s Spot drain    │
                                  └───────────────────┬────────────────────┘
                                                      │ Same-Region DirectPath ($0 egress)
                                                      ▼
           ┌────────────────────────────────────────────────────────┐
           │ Same-Region Google Cloud Storage (us-central1)         │
           │ CAS blobs, Golden Snapshots, incremental checkpoints   │
           │ Lifecycle: deploy/storage-lifecycle/gcs-lifecycle.json │
           └────────────────────────────────────────────────────────┘
```

### Components

1. **Control Plane ([`cloud-run-control.yaml`](./cloud-run-control.yaml))**:
   Runs `mabox-control-server` on **Cloud Run** with `autoscaling.knative.dev/minScale: "0"` and `maxScale: "10"`. Because `mabox-control-server` is a stateless, lock-free `tokio` + `hyper` HTTP/1.1 server, multiple revisions/instances scale horizontally behind Cloud Run with `MABOX_DATABASE_SCHEMA=normalized` and `MABOX_SCHEDULER_STRATEGY=most_loaded` (bin-packing).
2. **Metadata Database**:
   Serverless **PostgreSQL 17** — [Neon](https://neon.tech), [Supabase](https://supabase.com), Cloud SQL (scale-to-zero / small shared-core instance), or AlloyDB. All control state, sandbox leases, operation queues, and per-second metering records live in normalized relational tables (`MABOX_DATABASE_SCHEMA=normalized`).
3. **Object Storage**:
   A **same-region Google Cloud Storage bucket** (e.g., `us-central1`) storing content-addressed memory/disk blobs, Golden Snapshots, and incremental checkpoints. Keeping the bucket in the exact same single region as the GCE worker fleet eliminates intra-region network egress fees. Enable **Private Google Access** (and DirectPath) on the worker subnet to avoid Cloud NAT data-processing fees, and apply [`deploy/storage-lifecycle/gcs-lifecycle.json`](../storage-lifecycle/gcs-lifecycle.json) to expire orphaned staging leases and tier cold CAS blobs.
4. **KVM Worker Fleet (`0→N`) ([`gce-worker-startup.sh`](./gce-worker-startup.sh))**:
   Native GCE VMs running `mabox-node-agent serve-control` under systemd (`TimeoutStopSec=60` for graceful Spot preemption checkpointing):
   - **Machine types**: Intel nested-virtualization shapes (**`c3-highcpu`**, **`n4-highcpu`**, **`n2-highcpu`**), AMD **`n4d-highcpu`** (5th-gen EPYC Turin — the GCE AMD series supporting nested KVM), or native bare-metal **`*-metal`** SKUs (e.g. `c3-standard-192-metal`, `c3d-standard-360-metal`, zero nested-virt overhead). Other L1 AMD/ARM/E2 shapes (`c3d`, `n2d`, `t2a`, `c4a`, `e2`) do not support nested KVM. See [`docs/deployment.md`](../../docs/deployment.md) for the full matrix.
   - **Cloud-Agnostic Worker Driver & Density Policies**: Control plane and autoscaler shield underlying compute behind `MABOX_WORKER_DRIVER` (`auto` | `gce` | `http` | `static` | `none`) — plug in any cloud or bare-metal fleet via `HttpWorkerDriver` or `StaticPoolDriver`, or use the native HTTPS GCE REST adapter (zero `gcloud` CLI required in Cloud Run). Choose between `MABOX_AUTOSCALER_OVERSUBSCRIPTION_MODE=mild_sponge` (`most_loaded`, snap back to 1:1 comfort) and `high_density` (`dense_pack`, pack up to `4.0×` CPU / `2.5×` RAM governed by live physical RAM pressure + shared `MAP_PRIVATE` local page cache + node-shared lazy UFFD Range-GET cache + KSM + fast burst scale-down via `MABOX_AUTOSCALER_BURST_IDLE_COOLDOWN_SECS`).
   - **XFS `reflink=1` Storage**: Formats an attached NVMe Local SSD (`/dev/disk/by-id/google-local-nvme-ssd-0`) with `mkfs.xfs -f -m reflink=1,crc=1` mounted at `/var/lib/mabox`, or automatically provisions a sparse XFS `reflink=1` loopback image fallback (e.g., on `n4-highcpu-8` Hyperdisk nodes) so Linux `FICLONE` CoW disk cloning always remains active.

## Operating Tiers: Tier A vs. Tier B

| Dimension | Tier A — Pure Scale-to-Zero (`MIN_NODES=0`) | Tier B — 1 Warm Seed Node (`MIN_NODES=1`) |
| --- | --- | --- |
| **Autoscaler env file** | [`autoscaler-scale-to-zero.env`](./autoscaler-scale-to-zero.env) | [`autoscaler-warm-seed.env`](./autoscaler-warm-seed.env) |
| **Idle compute cost** | **Near `$0/mo`** (only GCS checkpoint storage + serverless PG) | **1 cheap Spot seed VM** (`c3-highcpu-4` Spot, ~$26–50/mo, 24/7) |
| **First-request latency after full idle** | **~15–20s** (pre-baked image) / **~35–50s** (stock Debian) + **~10–36ms** Golden Snapshot | **~10–36ms** immediate Golden Snapshot launch (zero worker wait) |
| **Burst handling** | Queues durably (`queue_if_unavailable=true` → `202`) + immediate wake | **Zero queue**: 1.5×/1.35× sponge absorbs burst while `n4-highcpu-8` boots, then idle-first rebalance |
| **Scale-in & consolidation** | `most_loaded` bin-packing + defrag drains fleet back to `0` after `IDLE_COOLDOWN_SECS=300` | `most_loaded` bin-packing + defrag consolidates back to `1` warm seed after `IDLE_COOLDOWN_SECS=300` |
| **Best fit** | Dev/staging, batch agents, intermittent CI/PR sandboxes, bursty low-traffic apps | Interactive user-facing AI agents, latency-sensitive coding/tool sandboxes |

## Files in This Directory

- [`cloud-run-control.yaml`](./cloud-run-control.yaml) — Cloud Run v1 `Service` manifest for `mabox-control-server` (`minScale: 0`, embedded HA autoscaler `POST /v1/autoscaler/reconcile`, Secret Manager bindings, `/readyz` + `/healthz` probes).
- [`gce-worker-startup.sh`](./gce-worker-startup.sh) — GCE startup script verifying KVM devices, mounting XFS `reflink=1` at `/var/lib/mabox`, writing mild overcommit sponge env config (`1.5×`/`1.35×` default) + GCP Spot preemption probe, and enabling `mabox-node-agent.service`.
- [`bake-worker-image.sh`](./bake-worker-image.sh) — Pre-bakes `xfsprogs`, `mabox-node-agent`, `firecracker`, `vmlinux`, and `rootfs.ext4` into a custom GCE image (`mabox-kvm-worker`) to cut cold worker boot to ~15–20s.
- [`autoscaler-scale-to-zero.env`](./autoscaler-scale-to-zero.env) — `mabox-autoscaler` preset for Tier A (`MABOX_AUTOSCALER_MIN_NODES=0`).
- [`autoscaler-warm-seed.env`](./autoscaler-warm-seed.env) — `mabox-autoscaler` preset for Tier B (`MABOX_AUTOSCALER_MIN_NODES=1`, `c3-highcpu-4` Spot seed + `n4-highcpu-8` burst + Spot stockout fallback).
- [`autoscaler-high-density.env`](./autoscaler-high-density.env) — Cloud-agnostic high-density cost-optimized policy preset (`MABOX_AUTOSCALER_OVERSUBSCRIPTION_MODE=high_density`, `dense_pack`, 60s burst cooldown, live host RAM + CPU pressure guardrails at `80%`, native HTTPS GCE REST `c3-highcpu`/`n4d-highcpu` or `http`/`static` bare-metal drivers).
- [`autoscaler-agent-high-overcommit.env`](./autoscaler-agent-high-overcommit.env) — Autonomous coding agent pool preset (`pool=agent`, `6.0×` CPU / `6.0×` RAM overcommit) protected by live `/proc/stat` `host_cpu_used_pct` + `/proc/meminfo` `host_memory_used_pct` scheduler avoidance, proactive scale-up, and idle-first rebalance (`MABOX_AUTOSCALER_MAX_HOST_CPU_USED_PCT=80`, `MABOX_AUTOSCALER_MAX_HOST_MEMORY_USED_PCT=80`).
- [`edge-proxy.env`](./edge-proxy.env) — Pool-local `mabox-edge-proxy` config for zero-lock multiplexed reverse-tunnel ingress (HTTP/1.1, WebSocket, noVNC/KasmVNC, PTY, `CONNECT` TCP, coalesced Auto-Resume, and HMAC-SHA256 host-only preview cookies).
- [`Caddyfile.edge-proxy`](./Caddyfile.edge-proxy) — Wildcard TLS front-door (`*.mabox.dev`, `*.<pool>.mabox.dev`) with zero-buffering streaming for VNC/WebSocket/PTY.

## Step-by-Step Deployment

### 1. Provision Same-Region GCS Bucket & VPC Private Google Access

```bash
export PROJECT_ID="your-gcp-project"
export REGION="us-central1"
export ZONE="us-central1-a"
export BUCKET="mabox-checkpoints-${PROJECT_ID}"

# Create a single-region bucket in the same region as your GCE workers ($0 intra-region egress).
gcloud storage buckets create "gs://${BUCKET}" \
  --project="${PROJECT_ID}" \
  --location="${REGION}" \
  --uniform-bucket-level-access

# Apply lifecycle rules to expire orphaned staging/checkpoints/ leases and tier cold CAS blobs.
gcloud storage buckets update "gs://${BUCKET}" \
  --lifecycle-file=deploy/storage-lifecycle/gcs-lifecycle.json

# Enable Private Google Access so workers reach GCS via Google's internal network (no NAT egress cost).
gcloud compute networks subnets update default \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --enable-private-ip-google-access
```

See [`deploy/storage-lifecycle/README.md`](../storage-lifecycle/README.md) for GCS Autoclass alternatives.

### 2. Create Service Accounts & Secret Manager Secrets

```bash
# Control plane service account (Cloud Run)
gcloud iam service-accounts create mabox-control --project="${PROJECT_ID}"
# Worker service account (GCE KVM hosts)
gcloud iam service-accounts create mabox-worker --project="${PROJECT_ID}"

# Grant worker access to the GCS checkpoint bucket
gcloud storage buckets add-iam-policy-binding "gs://${BUCKET}" \
  --member="serviceAccount:mabox-worker@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/storage.objectAdmin"

# Store database DSN and shared tokens in Secret Manager
printf '%s' "postgresql://mabox:STRONG_PASS@ep-example.us-central1.aws.neon.tech/mabox?sslmode=require" \
  | gcloud secrets create mabox-database-dsn --data-file=- --project="${PROJECT_ID}"

openssl rand -hex 32 \
  | gcloud secrets create mabox-control-api-token --data-file=- --project="${PROJECT_ID}"

openssl rand -hex 32 \
  | gcloud secrets create mabox-node-registration-token --data-file=- --project="${PROJECT_ID}"

# Grant secretAccessor to control and worker service accounts as needed
for secret in mabox-database-dsn mabox-control-api-token mabox-node-registration-token; do
  gcloud secrets add-iam-policy-binding "${secret}" \
    --project="${PROJECT_ID}" \
    --member="serviceAccount:mabox-control@${PROJECT_ID}.iam.gserviceaccount.com" \
    --role="roles/secretmanager.secretAccessor"
done

for secret in mabox-control-api-token mabox-node-registration-token; do
  gcloud secrets add-iam-policy-binding "${secret}" \
    --project="${PROJECT_ID}" \
    --member="serviceAccount:mabox-worker@${PROJECT_ID}.iam.gserviceaccount.com" \
    --role="roles/secretmanager.secretAccessor"
done
```

### 3. Deploy `mabox-control-server` to Cloud Run (`minScale: 0`)

Build and push the control server image (using `deploy/images/Dockerfile.control-server`), replace the `REPLACE_ME_*` placeholders in [`cloud-run-control.yaml`](./cloud-run-control.yaml), and apply:

```bash
gcloud run services replace deploy/serverless/cloud-run-control.yaml \
  --project="${PROJECT_ID}" \
  --region="${REGION}"

export CONTROL_URL="$(gcloud run services describe mabox-control-server \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --format='value(status.url)')"
echo "Control plane URL: ${CONTROL_URL}"
```

### 4. Stage Runtime Artifacts & Boot a KVM Worker (or Bake a Worker Image)

Upload `mabox-node-agent`, static musl `mabox-pause` (`cargo build --release --locked --target x86_64-unknown-linux-musl -p mabox-pause`, for `scratch`/`distroless`/`alpine` OCI images on `crun`/`gVisor`), `firecracker`, `vmlinux`, and `rootfs.ext4` to `gs://${BUCKET}/artifacts/v0.1.0/` (or pre-bake them into a custom GCE image family `mabox-kvm-worker` / `mabox-crun-worker` / `mabox-gvisor-gpu-worker` / `mabox-isolate-worker` for faster cold wakes):

```bash
gcloud storage cp \
  target/release/mabox-node-agent \
  target/x86_64-unknown-linux-musl/release/mabox-pause \
  /path/to/artifacts/firecracker \
  /path/to/artifacts/vmlinux \
  /path/to/artifacts/rootfs.ext4 \
  "gs://${BUCKET}/artifacts/v0.1.0/"
```

To verify a single Spot KVM worker manually (for example on `n4-highcpu-8` or `c3-highcpu-8` with `--enable-nested-virtualization`):

```bash
gcloud compute instances create mabox-worker-seed-1 \
  --project="${PROJECT_ID}" \
  --zone="${ZONE}" \
  --machine-type=n4-highcpu-8 \
  --provisioning-model=SPOT \
  --instance-termination-action=DELETE \
  --enable-nested-virtualization \
  --image-family=debian-12 \
  --image-project=debian-cloud \
  --service-account="mabox-worker@${PROJECT_ID}.iam.gserviceaccount.com" \
  --scopes=cloud-platform \
  --metadata="mabox-control-endpoint=${CONTROL_URL},mabox-gcs-bucket=${BUCKET},mabox-artifacts-gcs-prefix=gs://${BUCKET}/artifacts/v0.1.0" \
  --metadata-from-file="startup-script=deploy/serverless/gce-worker-startup.sh"
```

> **Local SSD tip**: On `c3-highcpu-8-lssd` or `n2-highcpu-8 --local-ssd=interface=NVME`, [`gce-worker-startup.sh`](./gce-worker-startup.sh) formats `/dev/disk/by-id/google-local-nvme-ssd-0` directly with `mkfs.xfs -f -m reflink=1,crc=1`. On Hyperdisk-only instances like `n4-highcpu-8`, it automatically creates a sparse XFS `reflink=1` loopback filesystem at `/var/lib/mabox` so Linux `FICLONE` CoW always works.

### 5. Bake a Golden Snapshot for ~30–50ms Sandbox Launches

On a warm KVM worker (with `/etc/mabox/node-agent.env` loaded), boot the base image once, warm the guest runtime, and commit an immutable Golden Snapshot directly to your GCS bucket:

```bash
sudo bash -c 'set -a; source /etc/mabox/node-agent.env; set +a; \
  mabox-node-agent bake-golden \
    --source-sandbox golden-default \
    --checkpoint-id v1 \
    --rootfs /rootfs.ext4 \
    --vcpu 1 \
    --memory-mib 512'
```

Reference the resulting `{ "source_sandbox": "golden-default", "checkpoint_id": "v1" }` in `MABOX_PROFILES_JSON` on both `mabox-control-server` (Cloud Run) and GCE workers (`mabox-profiles-json` instance metadata). New sandboxes using that profile skip kernel cold boot and clone in ~30–50ms using XFS `FICLONE` + chunked lazy UFFD.

### 6. Enable Embedded HA Autoscaler on Cloud Run (Zero `e2-micro` SPOF)

Instead of running a separate single-point-of-failure `e2-micro` VM, `mabox-control-server` embeds the autoscaler directly behind **`POST /v1/autoscaler/reconcile`** with a **lock-free PostgreSQL 17 CAS lease** (`mabox_autoscaler_state`) that persists per-node idle cooldowns across Cloud Run scale-to-zero restarts and prevents duplicate VM creation across concurrent Cloud Run replicas:

- **Event-driven fast wake**: When a sandbox queues on a 0-node/full cluster (`Assign` with `queue_if_unavailable: true` returning `202`) or a Spot worker reports a preemption notice, `mabox-control-server` immediately triggers an async lease-gated reconcile in milliseconds.
- **Periodic scale-down, rebalance & defrag (`$0/mo` Free Tier)**: Point a Google Cloud Scheduler job (3 jobs free per billing account) at `POST /v1/autoscaler/reconcile` every 1 minute:

```bash
gcloud scheduler jobs create http mabox-autoscaler-reconcile \
  --project="${PROJECT_ID}" \
  --location="${REGION}" \
  --schedule="* * * * *" \
  --uri="${CONTROL_URL}/v1/autoscaler/reconcile" \
  --http-method=POST \
  --headers="Authorization=Bearer ${MABOX_CONTROL_API_TOKEN},Content-Type=application/json" \
  --message-body='{}'
```

#### Optional: Pre-Bake a Custom Worker Image (~15–20s Cold Boot)

Run [`bake-worker-image.sh`](./bake-worker-image.sh) once per release to bake `xfsprogs`, `mabox-node-agent`, `firecracker`, `vmlinux`, and `rootfs.ext4` into a custom GCE image (`mabox-kvm-worker`), cutting cold scale-up time in half:

```bash
PROJECT_ID="${PROJECT_ID}" ZONE="${ZONE}" \
  ARTIFACTS_GCS_PREFIX="gs://${BUCKET}/artifacts/v0.1.0" \
  ./deploy/serverless/bake-worker-image.sh
```

#### Optional: Standalone `mabox-autoscaler` Daemon (Non-Cloud-Run / Custom Hosts)

If you prefer running the autoscaler outside Cloud Run (talking directly over native HTTPS/TLS), load either **Tier A** ([`autoscaler-scale-to-zero.env`](./autoscaler-scale-to-zero.env), `MIN_NODES=0`) or **Tier B** ([`autoscaler-warm-seed.env`](./autoscaler-warm-seed.env), `MIN_NODES=1` with `c3-highcpu-4` Spot seed + `n4-highcpu-8` burst + `1.5×/1.35×` mild overcommit sponge + Spot stockout fallback):

```bash
# Tier A — pure scale-to-zero (MIN_NODES=0)
set -a
source deploy/serverless/autoscaler-scale-to-zero.env
set +a
mabox-autoscaler

# Or Tier B — 1 cheap warm Spot seed + mild overcommit sponge (MIN_NODES=1)
set -a
source deploy/serverless/autoscaler-warm-seed.env
set +a
mabox-autoscaler
```

You can also trigger smooth idle-first overflow evacuation or low-utilization defragmentation on demand at any time:

```bash
# Smooth idle-first evacuation of overcommitted / pressured / preempting nodes
curl -fsS -X POST \
  -H "Authorization: Bearer ${MABOX_CONTROL_API_TOKEN}" \
  -H "Content-Type: application/json" \
  "${CONTROL_URL}/v1/nodes/rebalance" \
  -d '{}'

# Low-utilization bin-packing consolidation
curl -fsS -X POST \
  -H "Authorization: Bearer ${MABOX_CONTROL_API_TOKEN}" \
  -H "Content-Type: application/json" \
  "${CONTROL_URL}/v1/nodes/defrag" \
  -d '{}'
```

### 7. Query Per-Second Tenant Metering (`GET /v1/metering/usage`)

`mabox-control-server` tracks per-second active compute (vCPU-seconds, memory-MiB-seconds) and storage/checkpoint usage per tenant:

```bash
export MABOX_CONTROL_API_TOKEN="$(gcloud secrets versions access latest \
  --secret=mabox-control-api-token --project="${PROJECT_ID}")"

# Aggregate usage across all tenants or filter by tenant and RFC3339 / Unix time window
curl -fsS \
  -H "Authorization: Bearer ${MABOX_CONTROL_API_TOKEN}" \
  "${CONTROL_URL}/v1/metering/usage?tenant=acme"
```

### 8. Expose Sandbox Previews, WebSockets & noVNC/KasmVNC (`mabox-edge-proxy`)

`mabox` separates public ingress from KVM worker networking via a **zero-lock multiplexed reverse-tunnel edge proxy (`mabox-edge-proxy`)** that dials directly into each Firecracker VM's `vsock:1026` ingress bridge (even when the sandbox has zero public IP and egress-deny firewalls):

- **Cloud-Agnostic Multi-Pool Isolation**: Tag each worker pool with `MABOX_NODE_POOL=<pool>` (e.g. `gcp-us`, `hetzner-eu`, `onprem-gpu`). Scheduling, defrag, rebalance, and autoscaling strictly obey pool boundaries while sharing one control plane.
- **Zero-SPOF Active-Active Edge HA (`MABOX_EDGE_TUNNEL_ADDRS`)**: Run **2+ stateless `mabox-edge-proxy` replicas** per pool (on Fly.io Machines, GKE/MIG behind GCP LB, or 2 small multi-zone VMs behind Cloudflare/Caddy) and pass comma-separated endpoints to workers:
  ```bash
  MABOX_EDGE_TUNNEL_ADDRS="edge-a.us-central1.internal:9443,edge-b.us-central1.internal:9443"
  ```
  Every worker dials outbound to all pool edges simultaneously (~8 KiB RAM per idle socket). Any edge replica can restart or crash with instant failover and zero Redis/state synchronization.
- **Strict Subdomain Isolation & Host-Only Cookies**: Call `POST /v1/sandboxes/preview-url` (or `sandbox.getPreviewUrl(3000)` / `sandbox.getVncUrl()` in `@mabox/sdk`) to mint an HMAC-SHA256 URL (`https://6080-<sb>.<pool>.mabox.dev/vnc.html?mabox_token=...`). On first visit, `mabox-edge-proxy` verifies the token, redirects with `302` stripping the query secret, sets a **host-only `HttpOnly; SameSite=Lax`** cookie (no `Domain=` attribute), and strips the cookie before forwarding to untrusted guest code.
- **Coalesced Auto-Resume & Live-Stream Protection**: Concurrent HTTP/WebSocket requests hitting a `Paused` sandbox coalesce into a single `restore` call and hold open until ready. Workers report live ingress streams (`active_ingress_sandboxes`) on heartbeats so `rebalance` and `autopause` never interrupt active VNC/WebSocket/PTY sessions.
- **Wave 9 Zero-DB Edge Data Plane (`/_mabox/agent/{sandbox}/*`)**: Point `@mabox/sdk` at `edgeEndpoint` (with `MABOX_CONTROL_API_TOKEN` or a short-lived `scope="agent"` HMAC token minted via `POST /v1/sandboxes/agent-token`) to execute `exec`, chunked NDJSON `exec/stream`, native `fs/{read,write,stat,list}`, and RFC 6455 WebSocket bidirectional interactive `pty` directly over `Edge -> MaboxMux (port 0) -> vsock:1024` with **zero PostgreSQL writes**. Browser preview cookies and `scope="preview"` tokens are strictly rejected on agent endpoints.
- **Wave 9 Dynamic `2→N→2` Edge Discovery & GCE `bulkInsert`**: Set `MABOX_EDGE_ADVERTISE_TUNNEL_ADDR=<vpc-ip>:9443` on each `mabox-edge-proxy` replica (MIG / Fly.io / GKE) so it self-registers via `POST /v1/edge/heartbeat` (`mabox_edges` table in PG17) and workers dynamically reconcile tunnels from `/v1/node/poll` with zero dropped streams on healthy edges. On Cloud Run, `MABOX_GCE_USE_BULK_INSERT=true` provisions worker bursts via a single Compute Engine REST `instances/bulkInsert` call (with multi-zone + Spot→On-Demand fallback) instead of serial `gcloud` invocations.

```bash
# Run pool-local edge proxy (behind Caddyfile.edge-proxy, Cloudflare, or Fly.io Anycast):
set -a
source deploy/serverless/edge-proxy.env
set +a
mabox-edge-proxy
```

### 9. Native Zero-Downtime Releases & Rollouts (ADR-012)

`mabox` natively coordinates zero-downtime multi-plane rollouts across Cloud Run,
`mabox-edge-proxy`, and GCE KVM workers (see [ADR-012](../../docs/adr/ADR-012-native-release-and-sla-architecture.md)):

1. **Schema Expand & Cloud Run Cutover**:
   - Run `mabox-control-server migrate --apply` (one-off Cloud Run Job or CI step)
     to apply additive Expand DDL safely while `v_old` replicas keep serving.
   - Deploy the new Cloud Run revision using [`cloud-run-control.yaml`](./cloud-run-control.yaml)
     with `--no-traffic`, verify `GET /v1/version` and `GET /readyz`, then shift
     traffic (`10% -> 50% -> 100%`). `cloud-run-control.yaml` pins
     `MABOX_CONTROL_DRAIN_PRE_STOP_MS=1500` and `MABOX_CONTROL_DRAIN_TIMEOUT_MS=7000`
     to fit cleanly inside Cloud Run's 10-second `SIGTERM` shutdown window.
2. **Active-Active Edge Rolling Drain**:
   - Rolling-restart `mabox-edge-proxy` replicas one at a time. On `SIGTERM`,
     each edge flips `/readyz` to `503`, calls `POST /v1/edge/{edge_id}/deregister`
     so workers stop opening new streams to it, and waits up to
     `MABOX_EDGE_DRAIN_TIMEOUT_SECS` (default `120s`) for active VNC/PTY/WebSocket
     streams to finish cleanly.
3. **Dual-Track GCE KVM Worker Upgrades**:
   - **Track A (`mabox-node-agent` hot upgrade, 0 ms VM pause)**:
     [`gce-worker-startup.sh`](./gce-worker-startup.sh) stages `mabox-vm-shim`
     and configures `mabox-node-agent.service` with `KillMode=process` and
     `ExecReload=/bin/kill -USR2 $MAINPID` so `v_old` hands over live microVMs
     via `shim.sock` and drains existing `MaboxMux` streams while `v_new` takes
     all new traffic immediately.
   - **Track B (`Firecracker` / kernel / host-OS immutable Surge-and-Drain)**:
     The embedded autoscaler is release-aware: during an active `SurgeAndDrain`
     rollout it surges new `v_new` GCE workers (even rotating a Tier B
     `min_nodes=max_nodes=1` warm seed via `1 -> 2 -> 1`), waits for Golden
     Snapshot re-bake, drains `v_old` sandboxes per `SandboxPolicy.disruption`
     (with fenced `POST /v1/node/emergency-checkpoint` on Spot preemption), and
     terminates empty `Drained` `v_old` VMs immediately without waiting for
     `IDLE_COOLDOWN_SECS`.

```bash
# Register an immutable release manifest and execute a progressive rollout:
mabox release register --file release-v0.2.0.json
mabox rollout start --pool default --to v0.2.0 --strategy auto
mabox rollout status <rollout-id>
mabox rollout promote <rollout-id>      # auto-rolls back in <10s on SLO breach
mabox rollout rollback <rollout-id>     # manual emergency rollback
mabox node ls                           # inspect release_id & lifecycle_state
mabox node drain <node-id> --deadline-ms 300000
```

## Related Documentation

- [ADR-012: Native Release Management, Live Upgrades & Day-1 SLA Architecture](../../docs/adr/ADR-012-native-release-and-sla-architecture.md)
- [Kubernetes deployment, GCP machine selection, XFS CoW & GCS best practices](../../docs/deployment.md)
- [Strict 1:1 non-overcommit Helm overlay](../helm/mabox/values.cloud-strict-1to1.yaml)
- [Native control server API & environment reference](../../docs/control-server.md)
- [GCS / S3 object-store lifecycle templates](../storage-lifecycle/README.md)
