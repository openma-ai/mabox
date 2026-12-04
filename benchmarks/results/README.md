# Archived Benchmark Results

Every JSON file in this directory conforms to [`../schema/result.schema.json`](../schema/result.schema.json) and is checked by [`../harness/validate_result.py`](../harness/validate_result.py).

## Index

| Date (UTC) | File | Profile | Hardware & Virtualization | Object Store | What Was Measured |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 2026-12-04 | [`2026-12-04_aws_c7i-metal-24xl_prod.json`](2026-12-04_aws_c7i-metal-24xl_prod.json) | **`production`** | AWS `c7i.metal-24xl` (96 vCPU / 192 GiB Xeon 8488C, `l0_bare_metal`, `ap-southeast-2b`, EBS `gp3` 16k IOPS / 1 GB/s) | AWS S3 (`ap-southeast-2` `$0` VPC Gateway Endpoint) | **First L0 bare-metal production run (all 7 switches ON + zero-DB `mabox-edge-proxy`)**: all 7 official `computesdk/benchmarks` suites (`tti` seq/burst10/burst25, `pause-resume`, `cpu` 4-tier 1C–8C, `fs-io` 3 modes, `dax` 8C/16G **7/7**), zero-DB `1.22ms` Exec RTT, 2G cold S3 UFFD restore (`404.8ms`), RL `1→16/32` TAP fork, 75% saturated contention (`72C/72G`), guest `fio` 4K (`39.6k IOPS`). See audit: [`../PROD_BENCHMARK_AUDIT_2026-12-04.md`](../PROD_BENCHMARK_AUDIT_2026-12-04.md) |
| 2026-12-04 | [`2026-12-04_aws_m7i-flex-large_prod.json`](2026-12-04_aws_m7i-flex-large_prod.json) | **`production`** | AWS `3 × m7i-flex.large` (Xeon Platinum 8488C Sapphire Rapids, `l1_nested_kvm`, `ap-southeast-2a`, EBS `gp3`) | AWS S3 (`ap-southeast-2` VPC Gateway Endpoint) | **First 100% production run (all 7 switches ON)**: Warm-CAS TTI, Exec RTT, true cross-node cold S3 restore (2G+64 MiB & 4G), RL 1→6 TAP fork, + official `computesdk/benchmarks` (`tti`, `pause-resume`, `cpu`, `fs-io`, `dax`) |
| 2026-12-03 | [`2026-12-03_vultr_vbm-6c-32gb_e2286g.json`](2026-12-03_vultr_vbm-6c-32gb_e2286g.json) | `exploratory` | Vultr `vbm-6c-32gb` (Xeon E-2286G, `l0_bare_metal`, Chicago) | GCS (`us-central1`) | Local lifecycle, exec RTT, RL 1→16 fork, pre-PR#30 GCS restore matrix (pure Vultr ledger) |
| 2026-12-03 | [`2026-12-03_pr30_gcp_c4_gcs_ab.json`](2026-12-03_pr30_gcp_c4_gcs_ab.json) | `exploratory` | GCP `c4-standard-8-lssd` (Emerald Rapids, `l1_nested_kvm`, `us-central1-a`) | GCS (`us-central1` + `us-east4`) | PR #30 side-by-side Before vs After real GCS cold restore (+64 MiB live RAM scan + 8 GiB RAM snapshot) |

> **Production Audit Policy:** Only results with all 7 switches in [`../METHODOLOGY.md`](../METHODOLOGY.md) verified `true` may carry `"profile": "production"` (enforced by [`validate_result.py`](../harness/validate_result.py)).
