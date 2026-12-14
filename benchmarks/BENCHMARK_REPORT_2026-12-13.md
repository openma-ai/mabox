# Mabox Multi-Ecosystem Bare-Metal Benchmark Archive (2026-12-13)

> **Methodology & Zero-Mixing Contract (`benchmarks/METHODOLOGY.md` §2.1):**
> Every section below reports results from **one single hardware profile** with explicit Tenancy/Deployment SKU, Storage/Cache Tier, and Hardware/Virtualization Provenance. Results from **Cherry Servers `amd-epyc-9355`** (32c/64t Zen 5 + NVMe) and **Vultr `vbm-6c-32gb`** (6c/12t Xeon E-2286G + Enterprise SATA SSD) are **strictly segregated** and never mixed into a single leaderboard row.
>
> Both runs carry `"profile": "exploratory"` because `multi_node_private_network=false` (6/7 production checks ON: PostgreSQL 17 TLS, CN-mTLS + token auth, TAP + `nftables` firewall, 85% host RAM guardrail, real remote Cloudflare R2 `WEUR` object store, single hardware profile, external GCP `europe-west4-a` public HTTPS TLS 1.3 client).

---

## Profile A — Cherry Servers `amd-epyc-9355` (`NL-Amsterdam`)

- **Tenancy / Deployment SKU:** Single-Node Multi-Tenant Serverless Stack (`L3 Firecracker MicroVM`, 6/7 prod checks ON, `profile: exploratory`)
- **Storage / Cache Tier:** Warm Local `1 × 960 GB Micron 7450 PRO NVMe` (`XFS reflink=1`) + 4 KiB Golden Snapshot UFFD + Remote Cloudflare R2 (`WEUR`)
- **Hardware & Virtualization Provenance:** `L0 Bare Metal` — AMD EPYC 9355P (32 cores / 64 vCPUs, Zen 5), 128 GiB RAM, external GCP `europe-west4-a` public HTTPS TLS 1.3 client (`18.16–23.07 ms` RTT)
- **Single-SKU Cost Ledger (On-Demand):** `$1.11/hr` host → `32 × 2C/2G` slots (`100%`: `$0.0347/hr`, `70%`: `$0.0496/hr`)
- **Archived Raw JSONs:**
  - [`2026-12-13-cherry-nlamsterdam-epyc9355-opt-01-computesdk.json`](results/2026-12-13-cherry-nlamsterdam-epyc9355-opt-01-computesdk.json)
  - [`2026-12-13-cherry-nlamsterdam-epyc9355-opt-02-starsling.json`](results/2026-12-13-cherry-nlamsterdam-epyc9355-opt-02-starsling.json)
  - [`2026-12-13-cherry-nlamsterdam-epyc9355-opt-03-runson.json`](results/2026-12-13-cherry-nlamsterdam-epyc9355-opt-03-runson.json)
  - [`2026-12-13-cherry-nlamsterdam-epyc9355-opt-06-parity.json`](results/2026-12-13-cherry-nlamsterdam-epyc9355-opt-06-parity.json)

### 1. Official ComputeSDK 19/19 Suites (Profile A)

| Suite | Status | Score (0–100) | Key Median / Detail | Wall (s) |
| :--- | :--- | ---: | :--- | ---: |
| `tti_sequential` (`10×1`) | passed | **98.41** | TTI p50 **`113.53 ms`** (p95 `228.16 ms`) | 15.26 |
| `burst_tti` (`100×100`) | passed | **86.90** | TTI p50 **`1,168.57 ms`** (p95 `1,493.27 ms`, 100/100 OK) | 10.14 |
| `pause_resume` (`5×`) | passed | **98.11** | create p50 `99.36 ms`, pause p50 `117.41 ms`, verify OK | 10.92 |
| `snapshot` | passed | **98.36** | create p50 `109.89 ms` | 317.22 |
| `snapshot_fanout` | passed | **95.74** | create p50 `111.74 ms` | 20.28 |
| `cpu` (`1C–8C`) | passed | **42.75** | `8C`: `1,252.2 MB/s` 1T / `11,848.2 MB/s` 8T (`9.46×` scaling) | 69.52 |
| `filesystem_io` | passed | **80.11** | seq ins `43.72 ms`, batch `150.34 ms`, `8,997.2 QPS` (3/3 OK) | 33.81 |
| `dax` (`8C/16G`, 2M HugePages + `io_uring`) | passed | **80.27** | total p50 **`38.87 s`** (p95 `40.35 s`) | 126.45 |
| `volumes` | passed | **90.37** | passed | 11.96 |
| `filesystem_snapshot` | passed | **96.29** | create p50 `121.44 ms`, populate `120.03 ms` | 318.58 |
| `os_capabilities` | passed | **93.65** | capability score `93.65` | 14.88 |
| `burst_survival` | passed | **99.35** | TTI p50 `296.18 ms` | 69.16 |
| `cpu_burst` | passed | **62.00** | burst headroom `1.37×` | 15.63 |
| `fidelity` | passed | **95.98** | create p50 `132.22 ms`, all FS/isolation checks true | 137.11 |
| `fs_api` | passed | **67.80** | 40 KiB write `20.50 ms`, read `34.99 ms` | 43.49 |
| `rootfs` | passed | **80.37** | passed | 9.42 |
| `soak` | passed | **100.00** | uptime `100%`, integrity `100%`, `0` orphans | 129.67 |
| `oci_tti` (`ubuntu:24.04`) | passed | **73.53** | warm TTI p50 **`190.09 ms`** (cold pull p95 `9,617.25 ms`) | 18.50 |
| `ci_capabilities` (`dockerd` + pull/run/net) | passed | **100.00** | `100%` checks passed | 263.71 |

### 2. RunsOn Hardware Probe & Shape Parity Matrix (Profile A)

- **RunsOn (`8C/16G`, L0 NVMe, 2M HugePages + `io_uring`):** First-exec TTI **`273.61 ms`**, OpenSSL SHA-256 **`2,101.88 MB/s` (1T)** / **`16,763.79 MB/s` (8T)**, 4 GiB cache save **`2,245.8 MB/s` (`1.82 s`)** / restore **`2,469.6 MB/s` (`1.66 s`)**. *(Note: `bun` / `pnpm` / `cargo` were not yet baked into `dev-rootfs.ext4` during this pre-PR-#258 Cherry run, so `ts_opencode` / StarSling `pnpm` builds failed with missing tools and were re-tested on Vultr after PR #258.)*
- **Shape TTI Parity Matrix (`n=3` each):**
  - `1C/2G`: p50 **`283.35 ms`** (range `283.16–289.49 ms`)
  - `2C/4G`: p50 **`269.69 ms`** (range `212.08–271.62 ms`)
  - `4C/8G`: p50 **`279.81 ms`** (range `274.37–280.15 ms`)

---

## Profile B — Vultr `vbm-6c-32gb` (`ams`) — Full 6-Ecosystem Run (Post-PR #249 & #258)

- **Tenancy / Deployment SKU:** Single-Node Multi-Tenant Serverless Stack (`L3 Firecracker MicroVM`, 6/7 prod checks ON, `profile: exploratory`, `main @ 36b48996` + PR #249 4K/2M Golden Snapshots + PR #258 full-toolchain `dev-rootfs.ext4`)
- **Storage / Cache Tier:** Warm Local `1 × 894 GB Intel SSDSC2KG96 Enterprise SATA SSD` (`XFS reflink=1`) + 4 KiB & 2 MiB `hugetlbfs` Golden Snapshots (verified `8704/8704` free, `0` leaked pages) + Remote Cloudflare R2 (`WEUR`)
- **Hardware & Virtualization Provenance:** `L0 Bare Metal` — Intel Xeon E-2286G (6 cores / 12 vCPUs @ 4.00 GHz, no SHA-NI), 31.1 GiB RAM, external GCP `europe-west4-a` public HTTPS TLS 1.3 client (`23.62–29.16 ms` RTT)
- **Single-SKU Cost Ledger (1yr RI):** `$0.253/hr` host → `6 × 2C/2G` slots (`100%`: `$0.0422/hr`, `70%`: `$0.0602/hr`)
- **Archived Raw JSONs:**
  - [`2026-12-13-vultr-ams-vbm6c32gb-computesdk.json`](results/2026-12-13-vultr-ams-vbm6c32gb-computesdk.json)
  - [`2026-12-13-vultr-ams-vbm6c32gb-starsling.json`](results/2026-12-13-vultr-ams-vbm6c32gb-starsling.json)
  - [`2026-12-13-vultr-ams-vbm6c32gb-runson.json`](results/2026-12-13-vultr-ams-vbm6c32gb-runson.json)
  - [`2026-12-13-vultr-ams-vbm6c32gb-forkrl.json`](results/2026-12-13-vultr-ams-vbm6c32gb-forkrl.json)
  - [`2026-12-13-vultr-ams-vbm6c32gb-frigazzz.json`](results/2026-12-13-vultr-ams-vbm6c32gb-frigazzz.json)
  - [`2026-12-13-vultr-ams-vbm6c32gb-parity.json`](results/2026-12-13-vultr-ams-vbm6c32gb-parity.json)

### 1. Official ComputeSDK 19/19 Suites (Profile B)

| Suite | Status | Score (0–100) | Key Median / Detail | Wall (s) |
| :--- | :--- | ---: | :--- | ---: |
| `tti_sequential` (`10×1`) | passed | **97.71** | TTI p50 **`222.18 ms`** (p95 `239.73 ms`) | 11.07 |
| `burst_tti` (`100×100` on 6c host) | passed | **43.60** | TTI p50 `4,869.22 ms` (100/100 OK, CPU-saturated 6c) | 17.33 |
| `pause_resume` (`5×`) | passed | **96.22** | create p50 `248.40 ms`, pause p50 `273.19 ms` | 12.75 |
| `snapshot` | passed | **96.71** | create p50 `237.99 ms` | 320.56 |
| `snapshot_fanout` | passed | **91.74** | create p50 `241.12 ms` | 17.16 |
| `cpu` (`1C–8C`, no SHA-NI) | passed | **20.37** | `8C`: `518.1 MB/s` 1T / `2,272.5 MB/s` 8T (`4.39×` on 6c/12t) | 190.50 |
| `filesystem_io` | passed | **72.52** | seq ins `77.90 ms`, batch `225.67 ms`, `5,404.9 QPS` (3/3 OK) | 53.24 |
| `dax` (`8C/16G`, 2M Golden Snapshot) | passed | **68.67** | total p50 `62.62 s` | 195.72 |
| `volumes` | passed | **81.15** | passed | 15.64 |
| `filesystem_snapshot` | passed | **94.41** | create p50 `278.34 ms` | 322.85 |
| `os_capabilities` | passed | **85.00** | capability score `85.0` | 8.74 |
| `burst_survival` | passed | **98.79** | TTI p50 `523.37 ms` | 68.48 |
| `cpu_burst` | passed | **61.67** | burst headroom `1.30×` | 16.58 |
| `fidelity` | passed | **93.03** | create p50 `267.44 ms`, all FS/isolation checks true | 140.28 |
| `fs_api` | passed | **76.58** | 40 KiB write `44.41 ms`, read `41.17 ms` | 24.58 |
| `rootfs` | passed | **69.68** | passed | 9.95 |
| `soak` | passed | **100.00** | uptime `100%`, integrity `100%`, `0` orphans | 129.77 |
| `oci_tti` (`ubuntu:24.04`) | passed | **66.51** | warm TTI p50 `337.65 ms` (cold pull p95 `18,728.83 ms`) | 27.32 |
| `ci_capabilities` | passed | **65.00** | `dockerd` did not start within timeout on 6c SATA host | 263.66 |

### 2. RunsOn, StarSling, ForkRL, Frigazzz, & Parity (Profile B)

- **RunsOn (`8C/16G`, 2M Golden Snapshot):**
  - First-exec TTI: `616.63 ms`
  - Hardware probe: `fio` 4K 4-job **`326,189.6 IOPS`** (`1,274.18 MB/s`), OpenSSL SHA-256 `608.1 MB/s` (1T) / `3,529.8 MB/s` (8T)
  - 4 GiB cache (`zstd -1 -T0`): save **`2,638.8 MB/s` (`1.55 s`)**, restore **`1,095.3 MB/s` (`3.74 s`)**, verified `true`
  - `ts_opencode_cold_build`: **passed (`rc=0`)** in **`43.08 s`** (`35/35` Turborepo tasks, est. cost `$0.00288` @ 70% RI)
  - `rust_spotify_player_cold_build`: failed (`rc=101`, missing `cargo-fmt` wrapper — subsequently fixed in PR #261)
- **StarSling (`4C/8G`, `pnpm` 12.23):**
  - `better-auth`: TTI `221.57 ms`, clone `2.61 s` (OK), `pnpm install` **`29.83 s`** (OK), `typecheck` failed upstream (`rc=134` Node heap/TS errors)
  - `mastra`: TTI `273.26 ms`, clone `14.34 s` (OK), `pnpm install` **`59.61 s`** (OK), `build` failed (`rc!=0`, Node version — addressed in PR #261 upgrading to Node 24 LTS)
  - `openclaw`: TTI `240.84 ms`, clone `40.09 s` (OK), `install` failed (`rc!=0`, Node 24 requirement — addressed in PR #261)
- **ForkRL (Live CoW TAP Fork + 64 MiB Live RAM Integrity Verification):**
  - `1 → 16` fan-out: wall **`1.369 s`** (**`11.69 forks/s`**), first-exec TTI p50 `566.22 ms`, 64 MiB RAM scan p50 `478.38 ms`, **`16/16`** live RAM & isolation verified
  - `1 → 32` fan-out: wall **`2.831 s`** (**`11.30 forks/s`**), first-exec TTI p50 `1,525.64 ms`, 64 MiB RAM scan p50 `720.75 ms`, **`32/32`** live RAM & isolation verified
- **Frigazzz Agent Readiness & 20-Turn Tool Audit (via Edge Proxy):**
  - Cold-create first-exec TTI p50: **`226.26 ms`** (`min 218.70 ms`, `p95 260.16 ms`)
  - Weighted Readiness Score: **`97.74 / 100`** (Latency `95.47`, Reliability **`100.0`**)
  - 20-turn tool audit (`20/20` SHA-256 oracles verified): `fs_stat` p50 **`25.48 ms`**, `fs_write` p50 **`37.61 ms`**, `fs_read` p50 **`67.81 ms`**, `exec_sha256_oracle` p50 **`73.14 ms`**
- **Shape TTI Parity Matrix (`n=3` each):**
  - `1C/2G`: p50 **`317.22 ms`** (`314.69–374.33 ms`)
  - `2C/4G`: p50 **`233.65 ms`** (`222.24–279.89 ms`)
  - `4C/8G`: warm hit `229.61 ms`, cold/GC spikes `3,493.03 ms` / `10,928.35 ms` (p50 `3,493.03 ms`)
