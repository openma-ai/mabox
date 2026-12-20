# Mabox Full-Stack Production Bare-Metal Deployment

Turnkey, zero-shortcut production deployment for multi-node bare-metal Linux clusters (AWS `i7ie`/`i7i`/`c6id`/`c8gd`/`i8g.metal`, Vultr Bare Metal, Hetzner, or colocation), paired with a US public-internet benchmark driver that matches upstream leaderboard vantage points.

## Architecture (All 7 Production Checks ON + Public TLS Front-Door)

```text
External US Public Client (Separate VPC / US-East-2 / Vultr EWR / GitHub Actions US)
        │  HTTPS/TLS 1.3 :443 + Bearer Token (real US public internet, ~5-20ms RTT)
        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ ctrl (Public Edge + Control Plane host; ONLY :443 open publicly)        │
│  ├─ caddy.service (:443 TLS)                                            │
│  │    ├─ /_mabox/*  ──► 127.0.0.1:8080  mabox-edge-proxy (Zero-DB RPC)  │
│  │    └─ /v1/*      ──► https://127.0.0.1:8443  mabox-control-server    │
│  ├─ mabox-control-server.service (:8443 CN-mTLS + Bearer, :9100 metrics)│
│  ├─ mabox-edge-proxy.service (:8080 public, :9443 MaboxMux, :9101)      │
│  └─ postgresql@17 (normalized 17-table schema, ssl=on, localhost/VPC)   │
└──────────────▲───────────────────────────────────▲──────────────────────┘
               │ CN-mTLS :8443 + MaboxMux :9443    │ (100% private VPC)
     ┌─────────┴───────────────────┐     ┌─────────┴───────────────────┐
     │ node-l0-a (Bare-Metal L0)   │◄───►│ node-l0-b (Bare-Metal L0)   │
     │  ├─ RAID-0 NVMe XFS reflink │Peer │  ├─ RAID-0 NVMe XFS reflink │
     │  ├─ /mnt/mabox/{artifacts,  │CAS  │  ├─ /mnt/mabox/{artifacts,  │
     │  │              state}      │:9555│  │              state}      │
     │  ├─ TapPool netns+nftables  │     │  ├─ TapPool netns+nftables  │
     │  ├─ Golden Snapshot + UFFD  │     │  ├─ Golden Snapshot + UFFD  │
     │  ├─ ublk lazy rootfs        │     │  ├─ ublk lazy rootfs        │
     │  └─ 85%/75% RAM guardrails  │     │  └─ 85%/75% RAM guardrails  │
     └──────────────┬──────────────┘     └──────────────┬──────────────┘
                    └───────────────┬───────────────────┘
                                    ▼ ($0 VPC Gateway Endpoint / PrivateLink)
                         Real S3 / GCS Object Store
```

## Verified Upstream Benchmark Network Environments

Never drive benchmarks from a local developer laptop (especially cross-Pacific links that inject `+180–350 ms` RTT per request) and never compare in-VPC loopback runs against public leaderboards. Every major public benchmark runs from a **US cloud public-internet vantage point**:

| Ecosystem | Official Client Runner | Client Network Geography | Target Protocol |
| :--- | :--- | :--- | :--- |
| **ComputeSDK** (`computesdk/benchmarks`) | GitHub Actions `namespace-profile-default` (storage/browser: `aws-us-west-2`) | **US East (Northern Virginia / Ashburn, VA)** + Oregon | Public HTTPS API (~5–25 ms RTT to US-East clusters) |
| **StarSling HPC** (`starslingdev/hpc-sandbox-benchmarks`) | GitHub Actions `ubuntu-24.04` | **US East / Central (Microsoft Azure US)** | Public HTTPS API + guest egress to GitHub/npm/PyPI/crates.io |
| **RunsOn / cirunners.org** (`runs-on-demo/benchmark-public`) | GitHub Actions / AWS EC2 CI runners | **US East (`us-east-1` / Azure US)** | Direct runner build + US registry/cache egress |
| **FrigaZzz** (`FrigaZzz/agent-sandbox-benchmark`) | Containerized Python runner (`Dockerfile.runner`) | External cloud host (US/EU explicit provenance) | Public HTTPS SDK calls |
| **Daytona / Nibzard** | External CLI runner (`--target-region us`) | External US / EU host or GitHub Actions | Public HTTPS API |
| **WukLab / ForkRL** | Rollout orchestrator (`1→16/32` GRPO fan-out) | Same-region US client / orchestrator | HTTPS + host `smaps_rollup` RSS/PSS |

**Canonical Mabox Benchmark Setup**: Deploy the Mabox cluster in **US East** (e.g. AWS `us-east-1` or Vultr `ewr` New Jersey) and run `benchmarks/harness/run_all_ecosystems.py` from a **separate external US public VM** (e.g. AWS `us-east-2` Ohio, Vultr `ewr` outside the VPC, or GitHub Actions `ubuntu-24.04`) hitting `https://<public-domain-or-ip>` over the real US public internet (`<= 80 ms` enforced RTT gate).

## Quick Start

### 0. Stage Prebuilt CI Binaries & Guest VM Assets (Zero On-Host Compile)

Instead of compiling Rust, `vmlinux`, and `dev-rootfs.ext4` on a billed bare-metal server, fetch the verified bundles built by [`.github/workflows/prebuilt-prod-artifacts.yml`](../../.github/workflows/prebuilt-prod-artifacts.yml) into `/opt/mabox/bin` and `/opt/mabox/artifacts`:

```bash
# From a GitHub Release tag (public repo, no auth required):
sudo MABOX_RELEASE_TAG=nightly deploy/production/fetch-prebuilt-artifacts.sh

# Or directly from a GitHub Actions workflow run ID:
sudo MABOX_GH_RUN_ID=<run-id> deploy/production/fetch-prebuilt-artifacts.sh
```

### 1. Control Plane + Public HTTPS Edge (`ctrl`)

```bash
sudo \
  MABOX_BIN_DIR=/opt/mabox/bin \
  MABOX_PRIVATE_IP=172.31.10.10 \
  MABOX_PUBLIC_DOMAIN=bench.mabox.dev \
  MABOX_CONTROL_API_TOKEN="$(openssl rand -hex 24)" \
  MABOX_NODE_REGISTRATION_TOKEN="$(openssl rand -hex 24)" \
  MABOX_PREVIEW_SIGNING_SECRET="$(openssl rand -hex 24)" \
  MABOX_WORKER_IDS="node-l0-a,node-l0-b" \
  deploy/production/setup-control-edge.sh
```

> Without a DNS domain, set `MABOX_PUBLIC_IP=<elastic-ip>` instead of `MABOX_PUBLIC_DOMAIN`. Caddy serves TLS 1.3 on `:443` signed by `/etc/mabox/certs/ca.pem`, and external public clients pass `--ca-cert ca.pem` (never plaintext HTTP or insecure skip-verify).

### 2. Bare-Metal KVM Workers (`node-l0-a`, `node-l0-b`, optional `node-l1` / `node-arm64`)

Copy `/etc/mabox/certs/{ca.pem,<node-id>.pem,<node-id>.key}` from `ctrl` to each worker, then run:

```bash
sudo \
  MABOX_NODE_ID=node-l0-a \
  MABOX_PRIVATE_IP=172.31.10.21 \
  MABOX_CONTROL_PRIVATE_IP=172.31.10.10 \
  MABOX_NODE_REGISTRATION_TOKEN="<same-node-token>" \
  MABOX_PEER_AUTH_TOKEN="<shared-peer-token>" \
  MABOX_OBJECT_STORE_PROVIDER=s3 \
  MABOX_OBJECT_STORE_BUCKET=mabox-prod-cas \
  MABOX_OBJECT_STORE_REGION=us-east-1 \
  MABOX_BAKE_GOLDEN=true \
  deploy/production/setup-worker-metal.sh
```

For dedicated CI / ARM64 workers, add `MABOX_HOST_PRESET=ci-dedicated` and `MABOX_NODE_POOL=ci`.
For an L1 nested-KVM spillover node without local NVMe, add `MABOX_ALLOW_LOOP_XFS=true`.
Optional Prometheus scraping config for `:9100` (control), `:9101` (edge), and `:9102` (workers) is provided in [`prometheus.yml`](prometheus.yml).

### 2a. Non-KVM Cloud VM Workers (`gVisor` L2 + EROFS)

On standard cloud VMs without `/dev/kvm` (Ubuntu 22.04/24.04 LTS, Debian 12+, x86_64 or arm64), install the SHA-256-verified pinned gVisor release (`runsc` + `gvisor-bin/`), `erofs-utils`, `nftables`, and `mabox-node-agent` in one command using [`setup-worker-gvisor.sh`](setup-worker-gvisor.sh):

```bash
# Local dev / prerequisite-only install (for `mabox dev --runtime gvisor`):
sudo MABOX_INSTALL_ONLY=true deploy/production/setup-worker-gvisor.sh

# Full production L2 gVisor worker:
sudo \
  MABOX_NODE_ID=node-gvisor-a \
  MABOX_CONTROL_ENDPOINT=https://172.31.10.10:8443 \
  MABOX_NODE_REGISTRATION_TOKEN="<same-node-token>" \
  deploy/production/setup-worker-gvisor.sh
```

### 2b. Optional Per-Cgroup `zram` Compressed Memory Overcommit (2x–3x Active Density)

For high-density agent or interactive sandbox pools (`balanced` / `agent-density`), provision Linux `zram` compressed in-RAM swap before starting `mabox-node-agent`:

```bash
sudo MABOX_ZRAM_ALGO=zstd MABOX_ZRAM_SIZE_PCT=75 deploy/production/setup-zram.sh
```

Reference provisioning artifacts:
- [`setup-zram.sh`](setup-zram.sh): configures `/dev/zram0` (`zstd` with automatic `lz4` fallback, 50%–100% of host RAM), sets `vm.swappiness=100` and `vm.page-cluster=0`, disables disk swap, installs [`mabox-zram.service`](mabox-zram.service), and persistently disables host KSM (`/sys/kernel/mm/ksm/run = 0`).
- [`mabox-zram.service`](mabox-zram.service): boot-persistent systemd unit ordered `Before=mabox-node-agent.service`.
- [`cloud-init-zram.yaml`](cloud-init-zram.yaml): turnkey `#cloud-config` snippet for AWS/GCP/bare-metal worker user-data.

Once `/dev/zram*` is active, `mabox-node-agent` auto-detects the compressed pool with zero extra configuration:
- Enforces bounded per-sandbox `cgroup v2` `memory.swap.max` alongside `memory.high` across L1 (`crun`), L2 (`gVisor`), and L3 (`Firecracker`), capped at 25% of the host `zram` pool per sandbox (and `0` on `ci-dedicated`).
- Runs idle-aware proactive `memory.reclaim` on sandboxes idle for > 10 s without exec/ingress data flow, keeping TCP connections open and avoiding pause jitter.
- Exports Prometheus gauges/counters on `:9102/metrics`: `mabox_node_zram_orig_data_bytes`, `mabox_node_zram_compr_data_bytes`, `mabox_node_zram_compression_ratio`, `mabox_node_zram_swap_faults_total`, and `mabox_node_zram_effective_density_headroom_{bytes,ratio}`.
- **Security Invariant (No Cross-Tenant KSM)**: `mabox` never calls `MADV_MERGEABLE` and fails closed at startup in multi-tenant production if `/sys/kernel/mm/ksm/run == 1` (`INV-SEC1` / `MultiTenantIsolation.tla`). Hosts without `zram` degrade cleanly to uncompressed `memory.reclaim`.

### 3. Bootstrap External US Public Benchmark Client & Run All 6 Ecosystems

On a separate US public VM (e.g. AWS `us-east-2` or GitHub Actions `ubuntu-24.04`):

```bash
sudo \
  MABOX_PUBLIC_URL=https://bench.mabox.dev \
  deploy/production/setup-bench-client.sh
```

Then execute all 6 public ecosystems cleanly via [`../../benchmarks/harness/run_all_ecosystems.py`](../../benchmarks/harness/run_all_ecosystems.py) (see [`../../benchmarks/README.md`](../../benchmarks/README.md)).
