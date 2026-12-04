# 2026-12-04 Production Bare-Metal Benchmark Audit & Next-Run Checklist

This document is the permanent, unvarnished audit of the `2026-12-04` AWS `c7i.metal-24xl` production run ([`results/2026-12-04_aws_c7i-metal-24xl_prod.json`](results/2026-12-04_aws_c7i-metal-24xl_prod.json)) compared against live `2026-12-04` public leaderboards ([`baselines/competitors.json`](baselines/competitors.json)), plus the mandatory checklist before any future bare-metal benchmark.

---

## 1. Six Public Benchmark Ecosystems — Honest Coverage Audit

Do not confuse Mabox's internal `S1–S6` workload checklist ([`METHODOLOGY.md`](METHODOLOGY.md)) with the **6 external public benchmark ecosystems** we track:

| # | Public Benchmark Ecosystem | 2026-12-04 `c7i.metal` Status | What Was Missed / Required Next Run |
| :-: | :--- | :---: | :--- |
| **1** | [`computesdk/benchmarks`](https://github.com/computesdk/benchmarks) (live 38–43 providers) | **Complete** | Ran unmodified `tti` (seq / burst 10 / burst 25), `pause-resume`, `cpu` (1C/2C/4C/8C), `fs-io` (default/fsync/large), `dax` (8C/16G 7/7). Next run: add official `sandbox-snapshot` and `sandbox-snapshot-fanout` scripts directly + Burst 50–100. |
| **2** | [`starslingdev/hpc-sandbox-benchmarks`](https://github.com/starslingdev/hpc-sandbox-benchmarks) (15+ providers, 4C/8G) | **Incomplete** | Only ran guest `fio` 4K random write (`155 MB/s` on EBS `gp3`). **Missed**: `Better-Auth`, `Mastra`, `OpenClaw` full repo pipelines, Hardlink throughput, STREAM memory bandwidth, `iperf3`, registry DNS/HTTPS latency. |
| **3** | [`runs-on-demo/benchmark-public`](https://github.com/runs-on-demo/benchmark-public) (`runs-on.com` / `cirunners.org` CI) | **Not Run** | **Missed entirely**: Rust `aome510/spotify-player`, TS `anomalyco/opencode`, Docker `PostHog`, `bin/hw-bench.py`, and 4 GiB cache save/restore. |
| **4** | [`WukLab/ForkRL`](https://github.com/WukLab/ForkRL) (GRPO RL rollout infra) | **Partial** | Measured `1→16` (`0.638s`, `25.1/s`) and `1→32` (`1.257s`, `25.5/s`) with per-child TAP+nftables isolation. **Missed**: host RSS vs PSS memory sharing ratio (`smaps_rollup`) and direct ForkRL paper baseline comparison. |
| **5** | [`FrigaZzz/agent-sandbox-benchmark`](https://github.com/FrigaZzz/agent-sandbox-benchmark) | **Partial** | Covered Exec RTT (`1.22ms`), stateful memory resume (`101ms` / `405ms` cold S3), and unit cost (`$0.084/hr`); did not run its full multi-turn audit script. |
| **6** | `daytonaio/ai-sandbox-benchmark` & `nibzard/ai-sandbox-benchmark-2` | **Skipped** | Overlaps with ComputeSDK; optional secondary validation. |

---

## 2. True Competitive Standing (Live `2026-12-04` Data — Single Canonical Value)

- **Mabox Canonical Cost Ledger** (user-locked single value): AWS `us-east-1` `c7i.metal-24xl` **1-Year Standard Reserved / EC2 Instance Savings Plan (No Upfront)** = `$2.8339/hr` ÷ `48` active `2C/2G` slots ÷ `0.70` fleet utilization = **`$0.084/hr`** (100% theoretical capacity = `$0.059/hr`).
- **Retracted Stale Claim**: An earlier chart compared Mabox against stale `competitors.json` latencies (Blaxel `2,800ms`, Modal `2,437ms`). Against **live `2026-12-04` ComputeSDK data**, **Blaxel is `$0.083/hr` and `366 ms` Burst TTI**, so on `(Cost vs Burst TTI)` the current un-optimized Mabox build (`$0.084/hr`, `941ms` Burst / `507ms` serial) is **dominated by Blaxel** and is **not** on that Pareto frontier yet.

### Head-to-Head Scorecard (`computesdk.com` live 38–43 providers + StarSling)

| Benchmark Suite | Mabox (`c7i.metal-24xl`, 7/7 Prod) | Live Rank | E2B | Modal | Daytona | Blaxel | Vercel | #1 Leader | Honest Assessment |
| :--- | :--- | :---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- |
| **2C/2G Cost ($/hr)** | **`$0.084`** (1Yr RI @70%) | Tied #2 | `$0.133` | `$0.190` | `$0.105` | `$0.083` | N/A | Blaxel `$0.083` | **Strong**: 37% cheaper than E2B, 56% cheaper than Modal |
| **Burst TTI (score / p50)** | **`90.4`** (`941ms`, 25×) | `#13 / 42` | `86.7` (`1.17s`) | `92.2` (`656ms`) | `85.2` (`1.35s`) | `96.2` (`366ms`) | `94.6` (`468ms`) | Isorun `98.9` (`113ms`) | **Lagging leaders**: cold-booted Linux 6.1 instead of Golden Snapshot + no TAP pool |
| **Pause / Resume (score)** | **`92.5`** (Resume `101ms`, Pause `2.95s`) | **`#8 / 39`** | `91.9` | `0.0` | `17.7` | `85.7` | `86.8` | Styne `99.6` | **#1 among major clouds**, held back ~6 pts by synchronous 2G S3 upload |
| **Snapshot Restore (score)** | **`86.8`** (Cold S3 UFFD `405ms`) | `#16 / 39` | `85.9` | `94.5` | `33.0` | `69.6` | `0.0` | Arker `98.9` | Beats E2B/Blaxel/CF/Daytona; trails Modal due to sync S3 upload |
| **Snapshot Fan-Out (score)** | **`89.3`** (`1→16`, `0.64s`, TAP+fw) | **`#10 / 39`** | `88.0` | `93.8` | `37.6` | `83.2` | `0.0` | Styne `98.5` | Beats E2B/Blaxel/CF/Daytona even at stricter 1→16 |
| **CPU SHA-256 (score)** | **`39.1`** (`1,298 MB/s/vCPU`, `8C 10.05 GB/s`, `7.77×`) | `#11 / 39` | `14.9` | `21.6` | `40.7` | `43.1` | `29.8` | SFCompute `50.4` | **3.6× faster/vCPU than E2B**, 2.3× faster than Modal |
| **FS I/O SQLite (score)** | **`75.1`** (`fsync 92.9`, `default 84.8`, `large 52.5`) | **`#10 / 39`** | `67.0` | `78.1` | `71.9` | `73.5` | `63.6` | Groundbox `80.8` | Top 25% despite EBS `gp3` (no local NVMe) |
| **DAX 7-Phase (OpenCode)** | **`73.0 s`** (`63.5`, **7/7**) | `#28 / 44` | `77.4 s` | `48.4 s` | **`30.4 s`** | `60.3 s` | `69.7 s` | Daytona `30.4 s` | Beats E2B & CF; **wasted 22.1s running `apt-get` for Node** on bare image |
| **StarSling `fio` 4K RW** | **`154.6 MB/s`** (`39.6k IOPS`, `26.8µs`) | Bottom | `198.7` | `1,384` | N/A | `814.2` | `1,355` | Modal VM `1,384` | **Hardware bottleneck**: `c7i.metal` has no local NVMe (EBS `gp3` only) |
| **Zero-DB Exec RTT** | **`1.22 ms`** (`p99 1.71ms`) | — | ~50–150ms* | ~50–150ms* | ~50–150ms* | ~50–150ms* | ~50–150ms* | — | In-VPC Edge Proxy → vsock (`*`competitors include public internet RTT) |
| **75% Saturation (72C/72G)** | **`354.9 ms`** (`+66ms`, `96.4/100`) | — | Unreported | Unreported | Unreported | Unreported | Unreported | — | Strong multi-tenant isolation under 36 active background sandboxes |

---

## 3. Root Causes of Gaps vs Prior Exploratory Runs & Industry Leaders

1. **Why prior Vultr/GCP runs looked 5–25× faster**:
   - Vultr (`18.8ms` fork, `17–31ms` resume, `167ms` boot) and GCP (`223ms` cold GCS restore) ran **exploratory mode** (`postgres_normalized=false`, `mtls=false`, `tap_and_nftables=false`, loopback `127.0.0.1`) **on local NVMe**.
   - Enabling all 7 production switches added real overhead — and exposed 4 concrete production engineering gaps in Mabox.
2. **The 4 Concrete Production Gaps Exposed** (all documented for implementation in [`docs/adr/ADR-013-production-fast-path-snapshot-network-and-defaults.md`](../docs/adr/ADR-013-production-fast-path-snapshot-network-and-defaults.md)):
   1. **Bad Out-of-the-Box Defaults**: `MABOX_CONTROL_LONG_POLL_MS` defaulted to `0` (500ms sleep per command); `shards`, `concurrency`, and CAS cache tiers were not auto-derived from host hardware.
   2. **Cold Kernel Boot Instead of Template Golden Snapshot**: Mabox already implements `bake_golden_snapshot`, but default template creation still cold-booted Linux 6.1 instead of restoring the template's read-only Golden Snapshot (how E2B & Blaxel achieve `<150–366ms` with zero idle RAM waste).
   3. **Per-Sandbox `ip`/`nft` Subprocess Storm**: Every `create`/`resume`/`fork` spawned 4 subprocesses (`ip tuntap`, `ip addr`, `ip link`, `nft -f -`) contending on Linux `rtnl_mutex` and netfilter global locks, plus guest `eth0` IP rebind. E2B solves this with a pre-allocated dual-tier `netns`+TAP slot pool (`32 new / 100 reused`, `3s` return delay) and a single host `nftables` table.
   4. **Synchronous 2 GiB S3 Upload Blocking `pause`/`snapshot`**: Blocking API return on zstd chunking + S3 multipart upload added `~2.3s` to every pause/snapshot. Verified directly in `e2b-dev/infra` (`packages/orchestrator/pkg/server/sandboxes.go` `uploadSnapshotAsync`): production Firecracker platforms commit locally first, pin cache entries, and upload asynchronously with graceful-shutdown flush and disk-admission backpressure.
   5. **Base Image & Local NVMe Selection**: Bare Debian image spent `22.1s` in DAX `prepare` installing Node via `apt-get`, and `c7i.metal-24xl` lacked local NVMe.

---

## 4. Mandatory Pre-Flight Checklist Before Any Future Bare-Metal Benchmark

**Never spin up a bare-metal cloud cluster for benchmarking until every box below is checked:**

- [ ] **Code merged to `main` first**: All targeted ADR-013 optimizations + `W-TinyLFU` cache + pending bugfix PRs merged and CI green.
- [ ] **Local NVMe host selected** (and priced strictly on that exact SKU's 1-Yr Reserved or hourly rate — zero cross-SKU mixing):
  - Option 1 (existing balance): **Vultr** has ~`$59.21` credit remaining (check limit-increase ticket `NIB-66GNL` for `vbm-8c-64gb-amd` Zen 5 EPYC 4345P + `2×1.92 TB` local NVMe).
  - Option 2 (AWS `us-east-1` / `ap-southeast-2` 128 vCPU quota): `i7i.metal-24xl` (96 vCPU / 768 GiB / 22.5 TB Nitro NVMe) or `c7id` / `m8id` if comparing nested KVM.
- [ ] **All 7 Production Switches ON + Fast Paths Active by Default (Zero Special Bench Env Hacks)**:
  - `mabox-edge-proxy` wired for ALL exec / file / SDK traffic (never route benchmark exec through PG `/v1/exec`).
  - Default template backed by **Golden Snapshot** + standard dev base image (Node/git/curl pre-installed, zero benchmark repos pre-cached).
  - Network slot pool (`netns` + TAP + single-table `nftables`) enabled by default.
  - Unified async S3 upload enabled by default (with explicit `wait_durable` before cold cross-node S3 restore tests so cold S3 tests stay 100% honest).
  - Firecracker `v1.18.0+` installed on every worker; homogeneous virtualization tier (`L0` to `L0` only — never restore L1 snapshots onto L0 hosts).
- [ ] **All Target Public Suites Queued in One Run**:
  1. `computesdk/benchmarks`: `tti` (seq + burst 25/50/100), `pause-resume`, `snapshot`, `snapshot-fanout`, `cpu`, `fs-io`, `dax`.
  2. `starslingdev/hpc-sandbox-benchmarks` (4C/8G): `Better-Auth`, `Mastra`, `OpenClaw`, `fio` 4K/1M, Hardlink, STREAM, `iperf3`.
  3. `runs-on-demo/benchmark-public` (8C): Rust `spotify-player`, TS `opencode`, `hw-bench.py`, 4 GiB cache.
  4. `ForkRL` RL suite: `1→16` / `1→32` + host RSS/PSS `smaps_rollup` memory sharing ratio.
  5. Cold cross-node S3 restore (2G + 8G, explicitly verifying `lazy_remote=true` in worker journal for BOTH sizes!) + 75% saturated contention.
- [ ] **Single-Value Reporting Rule**: Report ONE canonical Mabox value per metric aligned directly with live competitor leaderboards, and destroy all cloud resources immediately after archiving validated JSON.
