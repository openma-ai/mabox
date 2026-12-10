# `mabox-duck` Real-Hardware OLAP & Kernel Isolation Benchmarks

This directory holds reproducible benchmark harnesses, dated upstream baselines, and real-hardware raw results for `mabox-duck` (RFC-0005 Serverless DuckDB + DuckLake on `mabox`).

## Provenance & Verification Standard

- **Hardware**: Vultr L0 bare metal (`vbm-4c-32gb`, `sgp`, Intel Xeon E3-1270 v6 @ 3.80 GHz, 4 physical cores / 8 threads, 32 GiB RAM, local SSD, `/dev/kvm` enabled), paired with same-region Cloudflare R2 (`apac`) and local PostgreSQL `16.16`.
- **Engines**: DuckDB `v2.0.1 (Cyanoptera)`, Firecracker `v1.11.0`, gVisor `runsc release-20261207.2`, stock Firecracker kernel `vmlinux-6.1.102`, and whitelist-trimmed `vmlinux-olap-6.12` (`6.12.19`, built from [duck-olap-6.12.config](../../deploy/mabox-duck/kernel/duck-olap-6.12.config)).
- **Profile**: `exploratory` (single-machine controlled OFF vs ON ablation; every cold run executes `sync` + `/proc/sys/vm/drop_caches = 3`; guest TPC-H outputs are captured losslessly on ext4 via `debugfs` to avoid UART FIFO truncation).
- **Raw archived JSONs**:
  - [2026-12-10_vultr_vbm-4c-32gb_4tier_kernel_showdown.json](results/2026-12-10_vultr_vbm-4c-32gb_4tier_kernel_showdown.json)
  - [2026-12-10_vultr_vbm-4c-32gb_olap_public.json](results/2026-12-10_vultr_vbm-4c-32gb_olap_public.json)
  - [2026-12-10_gcp_c4-standard-16-lssd_pmem_dax_16core.json](results/2026-12-10_gcp_c4-standard-16-lssd_pmem_dax_16core.json)
  - Upstream reference snapshots: [clickbench_official_refs.json](baselines/clickbench_official_refs.json)

---

## 1. 4-Tier Isolation & Whitelist-Trimmed Linux 6.12 Kernel Showdown

Measured on the same L0 bare-metal host with 4 guest vCPUs / 8 GiB guest RAM (`memory_limit = 6GB`) executing all 22 unmodified official TPC-H queries (`SF=1` and `SF=10`) plus live in-guest syscall security probes and Firecracker snapshot/restore cycles (512 MiB snapshot VM):

| Metric | L1 Native (0-isolation upper bound) | L2 gVisor (`systrap`) | L3 Firecracker Stock (`vmlinux-6.1.102`) | L3 Firecracker Trimmed (`vmlinux-olap-6.12`) | Trimmed vs Stock |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Kernel ELF Size** | Host | User-space Sentry | `38.89 MiB` | **`18.72 MiB`** | **−51.9%** |
| **Static `size` (`text+data+bss`)** | — | — | `21.20 MB` | **`13.38 MB`** | **−36.9%** |
| **Live In-Guest Security Probe** | Shared host kernel | User-space kernel | `modules=1`, `bpf=OPEN`, `io_uring=OPEN`, `user_ns=OPEN` | **`modules=1`, `bpf=ENOSYS`, `io_uring=ENOSYS`, `user_ns=DISABLED`, `thp=[always]`** | **All 3 CVE surfaces stripped** |
| **Guest Kernel RAM Used** | — | — | `171.30 MiB` | **`107.97 MiB`** | **−63.33 MiB (−37.0%)** |
| **Host `VmRSS` before Snapshot (512 MiB VM)** | — | — | `93.84 MiB` | **`79.43 MiB`** | **−15.4%** |
| **Snapshot Non-Zero Dirty Pages** | — | — | `82.88 MiB` | **`72.23 MiB`** | **−12.9%** |
| **Cold Boot Ready (p50)** | — | — | `222.01 ms` | **`215.46 ms`** | **−3.0%** |
| **Cold → First DuckDB Exec (p50)** | `36.89 ms` | `134.97 ms` | `317.42 ms` | **`310.55 ms`** | **−2.2%** |
| **Snapshot Restore → First DuckDB Exec** | — | — | `61.76 ms` (`API 2.67 ms`) | **`56.41 ms`** (`API 2.42 ms`) | **−8.7%** |
| **TPC-H SF=1 Cold (22Q)** | `1.993 s` | `2.940 s` (`+47.5%`) | `2.504 s` (`+25.6%`) | **`2.462 s`** (`+23.5%`) | **−1.7%** |
| **TPC-H SF=1 Hot (22Q)** | `1.516 s` | `2.166 s` (`+42.9%`) | `1.548 s` (`+2.1%`) | **`1.511 s`** (**−0.3% vs L1**) | **−2.4%** |
| **TPC-H SF=10 Cold (22Q)** | `17.610 s` | `25.222 s` (`+43.2%`) | `23.299 s` (`+32.3%`) | **`22.503 s`** (`+27.8%`) | **−3.4%** |
| **TPC-H SF=10 Hot (22Q)** | `15.257 s` | `20.667 s` (`+35.5%`) | `16.291 s` (`+6.8%`) | **`15.861 s`** (**`+4.0%`** vs L1) | **−2.6%** (**1.30× faster than gVisor**) |

### Key Architectural Takeaways

1. **L3 Firecracker (`vmlinux-olap-6.12`) strictly dominates L2 gVisor for OLAP**: gVisor `systrap` incurs a **`+35.5%` to `+47.5%`** throughput penalty on TPC-H SF=1/SF=10, whereas Firecracker with `vmlinux-olap-6.12` achieves **`1.511 s`** on SF=1 Hot (matching bare-metal L1 `1.516 s`) and **`15.861 s`** on SF=10 Hot (within **`4.0%`** of bare-metal L1 and **`1.30×` faster than gVisor**), while delivering hardware virtualization isolation.
2. **Fail-closed `allnoconfig` kernel trimming cuts memory density overhead by 37% and closes live kernel CVE surfaces**: `vmlinux-olap-6.12` cuts guest kernel RAM usage by **`63.3 MiB` (`−37.0%`)**, cuts snapshot dirty pages by **`12.9%`**, speeds up snapshot-restore-to-SQL to **`56.41 ms`** (**11.6× faster** than upstream MotherDuck `standard` `startup_time = 657 ms`), and enforces `ENOSYS` for `bpf`, `io_uring`, and `user_ns` while keeping `THP=[always]` and `PREEMPT_NONE`.
3. **Why not pure L1 across untrusted tenants?** Bare L1 shares the host kernel and cannot defend against kernel-escape adversaries (see [ADR-014](../../docs/adr/ADR-014-abstract-isolation-tiers-and-serverless-services.md) and [ADR-016](../../docs/adr/ADR-016-per-tenant-vm-crun-oci.md)). `mabox-duck` uses **1 Trust Domain = 1 Hardware Isolation Boundary** (outer L3 `vmlinux-olap` MicroVM or ADR-016 dedicated Cloud VM) with inner L1 namespaces/cgroups strictly *within* the same trust domain.

---

## 2. Official Unmodified Public OLAP Suites (L0 Bare Metal, 8 threads, 24 GiB limit)

### 2.1 TPC-H SF=10 (22 Official Queries, 60M `lineitem`, 2.19 GiB ZSTD Parquet)

| Storage Path | `drop_caches` | Total (22Q) | Geomean | Median | Speedup vs R2 Direct |
| :--- | :---: | ---: | ---: | ---: | ---: |
| **Cloudflare R2 Direct Cold** (OFF baseline, same-region `apac`) | Yes | `54.151 s` | `1.676 s` | `1.656 s` | `1.00×` |
| **Local NVMe WORM Cold** (`mabox-vfs` `FUSE_PASSTHROUGH` / Peer CAS parity) | Yes | **`15.919 s`** | `0.594 s` | `0.703 s` | **`3.40×`** |
| **Local NVMe WORM Hot Best** (best of 2 warm runs) | — | **`13.351 s`** | `0.498 s` | `0.568 s` | **`4.06×`** |

### 2.2 DuckLake Data Inlining on Real PostgreSQL 16.16 (100 Streaming Batches × 10 Rows)

| Mode | Ingest (100 batches) | Parquet Files (Pre-Flush) | Parquet Files (Post-Flush) | Flush Compaction | Post-Ingest Cold Scan | Post-Ingest Hot Scan |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **OFF** (`DATA_INLINING_ROW_LIMIT = 0`) | `981.15 ms` | `100` | `100` | — | `29.0 ms` | `9.0 ms` |
| **ON** (`DATA_INLINING_ROW_LIMIT = 1000`) | **`928.08 ms`** (`1.06×`) | **`0`** | **`1`** (**100× fewer files**) | `230.61 ms` | **`10.0 ms`** (**`2.90×` faster**) | **`6.0 ms`** (`1.50×`) |

### 2.3 Official ClickBench 100M (`hits.parquet`, 99,997,497 Rows, 43 Unmodified Queries)

| System / Configuration | Hardware / Notes | Load Time | Cold Total (43Q) | Hot Best Total (43Q) | Cold Geomean | Hot Geomean |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **`mabox-ducklake` (PG 16.16 + 26 WORM Parquet, this run)** | Vultr `vbm-4c-32gb` (4c/8t Xeon E3-1270 v6, `drop_caches=true`) | `71.66 s` | **`80.32 s`** | **`62.98 s`** | `0.453 s` | `0.329 s` |
| **`duckdb-parquet` (single 13.76 GiB file, this run)** | Same Vultr `vbm-4c-32gb` (`drop_caches=true`) | `0.00 s` | `84.92 s` | `67.43 s` | `0.546 s` | `0.425 s` |
| *Upstream Ref: DuckDB (Parquet, single)* | AWS `c6a.2xlarge` (8 vCPU EPYC Milan / 16 GiB, 2026-11-10) | `0.00 s` | `132.00 s` | `53.61 s` | — | — |
| *Upstream Ref: MotherDuck (DuckLake) `pulse`* | Hosted Serverless (`no-cold`, 2026-11-15) | `3755.06 s` | `415.49 s` | `349.19 s` | — | — |
| *Upstream Ref: MotherDuck (DuckLake) `standard`* | Hosted Serverless (`no-cold`, `startup_time=657ms`, 2026-11-15) | `39.05 s` | `88.97 s` | `22.73 s` | — | — |
| *Upstream Ref: MotherDuck (DuckLake) `jumbo`* | Hosted Serverless (`no-cold`, `startup_time=588ms`, 2026-11-15) | `27.90 s` | `44.22 s` | `13.24 s` | — | — |

> **Honest Hardware Attribution**: On identical 4c/8t Kaby Lake hardware, `mabox-ducklake` (PG 16 catalog + 26 compacted WORM Parquet files) beats single-file `duckdb-parquet` by **5.4% Cold** (`80.32 s` vs `84.92 s`) and **6.6% Hot** (`62.98 s` vs `67.43 s`) due to DuckLake zone-map pruning and multi-file parallel scan scheduling. Upstream `c6a.2xlarge` (`53.61 s` Hot) and MotherDuck `standard`/`jumbo` (`22.73 s` / `13.24 s` Hot) run on newer/larger multi-core cloud hardware (and MotherDuck upstream results carry the `no-cold` tag because hosted caches are not dropped).

---

## 3. 16-vCPU Modern Xeon (`c4-standard-16-lssd`) & Firecracker v1.18 `virtio-pmem DAX` Ablation

Measured on **GCP `c4-standard-16-lssd`** (`us-central1-a`, **16 vCPU Intel Xeon 6985P-C Granite Rapids**, 58.85 GiB DDR5, 375 GB local NVMe LSSD, `l1_nested_kvm`, Firecracker `v1.18.0`, DuckDB `v2.0.1`, trimmed `vmlinux-olap-6.12` `18.81 MiB` / 622 symbols `=y` with `CONFIG_VIRTIO_PMEM=y` + `CONFIG_FS_DAX_PMD=y` and all security strips verified live):

### 3.1 16-vCPU ClickBench 100M (43 Unmodified Queries) & TPC-H SF=10

| Configuration | Environment | TPC-H SF=10 (Cold / Hot) | ClickBench 100M Cold (43Q) | ClickBench 100M Hot Best (43Q) | Guest `Cached` RAM |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **`mabox-ducklake` (PG16 + 26 WORM Parquet)** | 16 vCPU Granite Rapids Host (`drop_caches=3`) | — | **`27.67 s`** (`geomean 0.184 s`) | **`19.45 s`** (`geomean 0.138 s`) | Host native |
| **`duckdb-parquet` (single 13.76 GiB file)** | 16 vCPU Granite Rapids Host (`drop_caches=3`) | `6.15 s / 4.72 s` | `29.75 s` (`geomean 0.235 s`) | `20.36 s` (`geomean 0.183 s`) | Host native |
| **L3 Firecracker `vmlinux-olap-6.12` + `virtio-pmem DAX`** | 16 vCPU MicroVM (`l1_nested_kvm`, `dax=always`) | `8.34 s / 5.47 s` | **`38.00 s`** (`geomean 0.305 s`) | **`23.92 s`** (`geomean 0.198 s`) | **`48.1 MiB`** (on 14.8 GB dataset!) |
| *Upstream Ref: MotherDuck (DuckLake) `standard`* | Hosted Serverless (`no-cold`, `startup_time=657ms`) | — | `88.97 s` | `22.73 s` | Managed |
| *Upstream Ref: DuckDB (Parquet, single)* | AWS `c6a.2xlarge` (8 vCPU EPYC Milan) | — | `132.00 s` | `53.61 s` | Host native |

### 3.2 Controlled Storage-Path Ablation Inside 16-vCPU Firecracker `vmlinux-olap-6.12` (TPC-H SF=10, 22Q)

| Firecracker Storage Path | Host-Cold + Guest-Cold (`drop_caches=3`) | Host-Warm + Guest-Cold (Serverless Wake) | Guest-Hot | Guest `Cached` RAM After Scan | Guest `Used` RAM After Cold |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **`virtio-pmem DAX` (`ro,dax=always`)** | **`8.344 s`** | **`7.481 s`** | **`5.467 s`** | **`46.64 MiB`** (**34–42× less!**) | **`680.36 MiB`** (**2.0× less!**) |
| `virtio-blk` (`io_engine=Sync`) | `8.676 s` | `7.644 s` | `5.591 s` | `1,588.01 MiB` | `1,355.77 MiB` |
| `virtio-blk` (`io_engine=Async` + `ra=4M`) | `9.145 s` | `7.635 s` | `5.474 s` | `1,945.60 MiB` | `1,355.73 MiB` |

> **Key Proof**: For immutable read-only WORM Parquet volumes, **`virtio-pmem` (`read_only: true`) + `ext4 -o ro,dax=always`** strictly Pareto-dominates `virtio-blk` across **all 4 measured dimensions** (Cold, Warm Wake, Hot, and a **34×–42× reduction in guest page-cache RAM** — scanning the entire 14.78 GB ClickBench dataset inside a MicroVM using only **`48.1 MiB`** of guest page cache).

---

## 4. Reproducing Locally or on Linux Bare Metal

```bash
# 1. Build the fail-closed whitelist Linux 6.12 OLAP kernel (~100s on 8 vCPU Linux x86_64):
bash deploy/mabox-duck/kernel/build-olap-kernel.sh /var/tmp/vmlinux-olap-6.12

# 2. Run the 4-tier L1 vs L2 gVisor vs L3 Stock vs L3 Trimmed showdown (requires /dev/kvm):
python3 benchmarks/duck/run_kernel_gvisor_olap_ablation.py \
  --firecracker-bin /usr/local/bin/firecracker \
  --stock-kernel /var/tmp/vmlinux-stock-6.1 \
  --trimmed-kernel /var/tmp/vmlinux-olap-6.12 \
  --runsc-bin /opt/gvisor/runsc \
  --duckdb-bin /usr/local/bin/duckdb \
  --vcpu 4 --mem-mib 8192 --output /tmp/4tier.json

# 3. Run official TPC-H SF=10 (R2 vs NVMe) + PG16 DuckLake Inlining + ClickBench 100M 43Q:
python3 benchmarks/duck/run_olap_benchmarks.py \
  --duckdb-bin /usr/local/bin/duckdb --tpch-sf 10 --threads 8 --memory-gb 24 \
  --output /tmp/olap_public.json
```
