# Mabox Benchmark Methodology

This document defines the exact rules required for a Mabox benchmark run to be comparable, reproducible, and honest.

## 1. Production Compliance Contract

Every result file must declare `"profile": "production"` or `"profile": "exploratory"`.

A run **cannot** be labeled `"production"` unless **all 7** checks below are verified `true` and recorded in `production_checks`:

| Check Key | Requirement |
| :--- | :--- |
| `postgres_normalized` | Control plane backed by real PostgreSQL 17 using the `normalized` schema (not `MemoryStore`, `FileStore`, or `LsmStore`). |
| `mtls_and_token_auth` | Control plane and worker transport protected with `rustls` mTLS certificates and API token authentication (never plaintext HTTP / open auth). |
| `tap_and_nftables_firewall` | Workers run with `MABOX_TAP_NETWORKING=true` and active `nftables` L3 egress + anti-SSRF rules. |
| `memory_guardrail_85pct` | Workers enforce `MABOX_MEMORY_MAX_UTILIZATION_PCT=85` and `MABOX_BALLOON_RECLAIM_THRESHOLD_PCT=75`. |
| `real_remote_object_store` | Durable checkpoint/snapshot storage uses a real cloud object store (`s3` or `gcs`, e.g., AWS S3 via VPC Gateway Endpoint or GCS native API) — never local disk mocks. |
| `multi_node_private_network` | Control plane and at least two worker nodes communicate over real VPC private IPs (never `127.0.0.1` loopback). |
| `single_hardware_profile` | Every metric and unit cost in the result file comes strictly from one named hardware SKU in one region, with zero data mixed from other clouds or instance classes. |

[`harness/validate_result.py`](harness/validate_result.py) hard-fails any `"production"` JSON that violates any of these 7 checks.

## 2. Zero-Mixing & Fair Pricing Ledger

- **One machine = one result = one ledger**: Never combine latency from Cloud A with hourly pricing from Cloud B.
- **Explicit virtualization level**: Always record `l0_bare_metal` vs `l1_nested_kvm` explicitly. Nested KVM overhead must never be hidden or silently extrapolated to bare metal.
- **Conservative utilization pricing**: Always report both:
  - `100%` theoretical host capacity cost per active sandbox hour (`host_hourly_usd / concurrent_sandboxes`), and
  - `70%` realistic production fleet utilization cost (`host_hourly_usd / (concurrent_sandboxes * 0.70)`), plus a clear note on whether control-plane and object-store overhead are included.
- **External US public-internet client execution (MANDATORY for competitor comparisons)**: Every benchmark intended for comparison against hosted providers (E2B, Blaxel, Modal, Vercel, Fly.io, Daytona, Namespace) MUST drive the public HTTPS/TLS Edge Proxy endpoint from an **external US cloud host outside the cluster VPC** (never from a local developer/residential laptop over a trans-Pacific link that adds `+180–350 ms` RTT, and never from inside the cluster VPC). This aligns 1:1 with verified upstream benchmark runners:
  - `computesdk/benchmarks`: GitHub Actions `namespace-profile-default` (Northern Virginia / Ashburn, VA) and `aws-us-west-2` (Oregon) over public HTTPS.
  - `starslingdev/hpc-sandbox-benchmarks`: GitHub Actions `ubuntu-24.04` (Microsoft Azure US) over public HTTPS.
  - `runs-on-demo/benchmark-public`: US CI runners (`us-east-1` / Azure US).
  - `FrigaZzz/agent-sandbox-benchmark` & `nibzard/ai-sandbox-benchmark-2`: External cloud client (`--target-region us`) with recorded network provenance.
  - Record `"client_network_origin": "public_internet"`, `"client_region"`, `"client_provider"`, and measured `"public_https_rtt_ms"` (`/readyz` baseline). Harnesses enforce a fail-closed check rejecting RFC1918/loopback targets and flagging median public HTTPS RTT `> 80 ms` (preventing accidental overseas laptop runs). Use `"client_network_origin": "vpc_internal"` only for internal profiling — never compare `"vpc_internal"` numbers directly against public hosted leaderboards.
- **True First-Exec TTI (NEVER report `InstanceStart` / `observed == Running` as TTI)**: Because `mabox-node-agent` reports `observed == Running` as soon as Firecracker `InstanceStart` completes (before guest kernel boot / `mabox-init` readiness on cold boots or disk-only restores), every create, cold-boot, resume, restore, and fork latency metric MUST be timed end-to-end until the **first in-guest `exec` command returns `exit_code == 0`** (`node -v` / `echo ok`).
- **Unmodified official harnesses only**: Competitor leaderboard comparisons MUST run unmodified upstream suites (`computesdk/benchmarks` via `harness/computesdk_mabox_provider.ts`, `starslingdev/hpc-sandbox-benchmarks`, and `harness/run_prod_suite.py`). Ad-hoc scripts may only be tagged `"profile": "exploratory"` and never archived as leaderboard parity.

### 2.1 Product-Semantic Leaderboard Reporting Contract (Production Workloads Only)

Every benchmark result placed on a leaderboard, comparison table, chart, or PR summary MUST obey two strict rules so readers never mistake an internal diagnostic ablation for a shippable product tier:

1. **Primary leaderboards accept end-to-end production workloads only**:
   - Every Mabox row compared against external products (e.g., ClickBench vs MotherDuck/Snowflake/BigQuery, ComputeSDK vs E2B/Modal/Blaxel) MUST run the **full end-to-end production data and control path** of a real customer-facing deployment mode (for example, `mabox-duck` multi-tenant Serverless MUST run inside an L3 Firecracker MicroVM connected to the real HA PostgreSQL DuckLake catalog and `mabox-vfs` — never a bare host process or an offline MicroVM reading a raw local file without the catalog/VFS stack).
   - Single-variable engineering ablations (bare-host zero-virtualization ceilings, `virtio-blk` vs `virtio-pmem` isolated storage microbenchmarks, kernel-trimming deltas) MUST stay segregated in an explicit **"Engineering Ablation Appendix (Non-Leaderboard)"** and MUST NOT be mixed into product leaderboards.
2. **Every row MUST declare explicit business/product semantics — never opaque internal labels**:
   - Never label a row with ambiguous internal shorthand such as `16c Host` or `L3 DAX`.
   - Always declare all three product dimensions explicitly on the row or subtitle:
     1. **Tenancy & Deployment Tier (Business SKU)**: e.g., `Multi-Tenant Serverless (Shared Host · L3 Firecracker Hardware Isolation)` vs `Dedicated Enterprise Node (ADR-016 · Single-Tenant Exclusive Host)`. Even when an exclusive-host run is a legitimate production SKU, its single-tenant exclusive-host business semantic MUST be stated explicitly alongside any multi-tenant SKU.
     2. **Storage & Cache Hit Layer**: explicitly distinguish `Cold Remote Object Store (OSS/R2/GCS)` vs `Warm Local NVMe / Tier-2 Peer CAS Hit` vs `Hot In-Memory`, and preserve upstream `Cold` vs `Hot` splits (noting upstream `[no-cold]` tags explicitly).
     3. **Hardware & Virtualization Provenance**: exact SKU, vCPU/RAM, storage media (`Local NVMe` vs `EBS/PD`), and `l0_bare_metal` vs `l1_nested_kvm`.

## 3. Standardized Workload Suites

Suites align with industry benchmarks (notably [ComputeSDK Benchmarks](https://github.com/computesdk/benchmarks): TTI Sequential/Staggered/Burst, DAX 7-step developer loop, and Snapshot/Restore) while adding Mabox's core cross-node UFFD lazy restore and RL fork fan-out workloads.

### S1: TTI — Time To Interactive (ComputeSDK-Aligned)
Measures wall-clock latency from `POST /v1/sandboxes` (`create`) until the first guest command (`exec "echo ok"` / `node -v`) succeeds:
- **Sequential**: `N >= 10` serial cold creations (warm local base OS CAS, cold microVM boot).
- **Staggered**: `N` sandboxes launched with `200 ms` spacing (queue depth & scheduler ramp).
- **Burst**: `N` concurrent sandboxes launched simultaneously (`N = 16` on small hosts, `N = 50–100` on 96+ vCPU bare metal).
- **Metrics**: `min`, `p50`, `p95`, `p99`, `max`, `success_rate`, and ComputeSDK composite score (`trimmed_5pct`, 10 s ceiling: `(0.60 * p50_score + 0.25 * p95_score + 0.15 * p99_score) * success_rate`).

### S2: MicroVM Lifecycle & Vsock Exec RTT
- Warm-CAS cold boot (`2 vCPU / 2 GiB`).
- Standby pause (first & incremental) and standby resume.
- Hibernate pause (first & incremental) and local hibernate resume (`file_map_private` vs `uffd`).
- Golden template commit and instant CoW fork.
- Vsock exec RTT: `50× sh -c "echo ok"` and `20× node -e "console.log(1+1)"`.

### S3: Cross-Node Cold Remote Restore (S3 / GCS)
Simulates a sandbox paused on **Node A**, uploaded to real S3/GCS, and restored on **Cold Node B** with zero local checkpoint cache:
- **Cold-Node Purge Protocol (CRITICAL)**: On Node B before each cold run, delete `checkpoints/`, `cache/`, `lazy/`, `refs.json`, and every non-base blob under `objects/**`, while **preserving** the warm base OS blob and its entry in `verified-cache.json` (otherwise Node B spends ~2.5 s re-hashing the static 4 GiB base rootfs).
- **Live Workload**: `2 vCPU / 2 GiB` sandbox running a live Python process holding `64 MiB` of non-zero deterministic memory pages (`bytearray` with checksum verification).
- **Measurements (p50 of >= 3 cold runs)**:
  1. `pause_upload_s`: Pause + upload to real remote object store.
  2. `restore_api_ms`: Control-plane `resume` API wall latency on Cold Node B.
  3. `first_shell_exec_ms` & `e2e_restore_plus_shell_ms`: Time until first shell command completes.
  4. `scan_64mib_live_ram_exec_ms` & `e2e_restore_plus_64mib_scan_ms`: Checksumming all `64 MiB` live RAM pages over UFFD remote demand paging.
  5. `second_64mib_scan_exec_ms`: Re-scan after resident in guest RAM.
  6. `remote_range_fetches` & `remote_bytes_fetched`: Exact worker `lazy_stats`.
- **Large RAM Test**: `4 vCPU / 8 GiB` sandbox pause + upload + cold-node restore + first shell (verifies no Firecracker snapshot timeout).
- **Same-Node Affinity Baseline**: Recorded separately as `same_node_affinity_hit` for contrast.

### S4: RL Fan-Out (`1 -> 16` Parallel Fork)
- Parent sandbox allocates live verifiable memory state, pauses into a golden checkpoint.
- Fork `16` concurrent children from the same checkpoint, verify `16/16` live RAM checksums and `16/16` cross-child isolation (mutating RAM/disk in child `i` never leaks to child `j`).
- Record per-fork `p50/p95/max`, total fan-out wall time, `forks/sec`, host RSS vs PSS (`smaps_rollup`), and effective memory overcommit ratio.

### S5: DAX Real Developer Loop & Disk I/O (ComputeSDK-Aligned)
- **DAX 7-Phase Loop** (inside `4 vCPU / 8 GiB` sandbox):
  1. System packages / Node.js verify
  2. Bun availability / unpack
  3. Shallow clone pinned repo commit
  4. Dependency install (`bun install` / `npm ci`)
  5. Typecheck / compile (`bun typecheck` / build)
  - Report per-phase median durations and `completed_phases / total_phases`.
- **Disk I/O**: `fio` 4K random write IOPS inside guest (`direct=1`, `iodepth=32`).

### S6: Multi-Tenant Saturated Contention
- Fill host to `75–80%` active vCPU/RAM with background sandboxes performing mixed CPU + disk I/O + memory allocation.
- Re-run `S1` (Sequential TTI) and `S3` (Cold Remote Restore) while saturated, reporting p50/p95/p99 degradation vs empty host.
