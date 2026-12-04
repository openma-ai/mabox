# Mabox Benchmarks

This directory is the single source of truth for Mabox benchmark methodology, verified competitor/hardware baselines, production benchmark harnesses, and archived raw results.

## Directory Layout

- [`METHODOLOGY.md`](METHODOLOGY.md): Hard contract for **production-grade** benchmark runs, workload definitions (aligned with ComputeSDK TTI/DAX plus Mabox cross-node UFFD restore & RL fan-out), and strict anti-mixing rules.
- [`baselines/competitors.json`](baselines/competitors.json): Dated, source-linked reference data for sandbox & CI providers (CPU class, runtime, published latency, pricing).
- [`baselines/hardware.json`](baselines/hardware.json): Dated cloud and bare-metal host catalog (CPU generation, virtualization level `L0` vs `L1`, NVMe, live pricing).
- [`schema/result.schema.json`](schema/result.schema.json): Canonical JSON schema for every file under `results/`.
- [`harness/run_prod_suite.py`](harness/run_prod_suite.py): Unified production benchmark runner with mandatory preflight checks (PostgreSQL `normalized`, rustls mTLS + auth, TAP + `nftables`, 85% memory guardrail, real S3/GCS, multi-node private VPC).
- [`harness/computesdk_mabox_provider.ts`](harness/computesdk_mabox_provider.ts): Zero-dependency ComputeSDK provider adapter for running official [`computesdk/benchmarks`](https://github.com/computesdk/benchmarks) suites (`tti.bench.ts`, `dax.bench.ts`, `cpu.bench.ts`, `sandbox-fs-io.bench.ts`, `sandbox-pause-resume.bench.ts`) directly against a live Mabox control plane over HTTPS + mTLS.
- [`harness/validate_result.py`](harness/validate_result.py): Enforces schema validity, production compliance, and zero cross-machine mixing.
- [`harness/render_report.py`](harness/render_report.py): Renders a single-machine HTML comparison report strictly from one `results/*.json` file plus `baselines/competitors.json`.
- [`results/README.md`](results/README.md): Index of all recorded runs, honestly tagged `production` vs `exploratory`.

## Non-Negotiable Rules

1. **Production means 100% production switches ON**: A result file may only set `"profile": "production"` if **all 7** `production_checks` pass automatically in [`harness/validate_result.py`](harness/validate_result.py). Stripped-down or single-node runs must be tagged `"profile": "exploratory"`.
2. **One machine = one result = one pricing ledger**: Never mix numbers across clouds, CPU generations, or `L0 bare metal` vs `L1 nested KVM` in the same report column.
3. **Never confuse local cache with remote cold restore**: Same-node local hits (`file_map_private`) and cross-node cold object-store restores (`uffd_remote`) must always be measured and reported separately.
4. **Always archive raw JSON before cleanup**: Destroy all temporary cloud resources immediately after saving verified JSON under `results/`.

## Quick Commands

```bash
# 1. Validate all archived results and baselines
python3 benchmarks/harness/validate_result.py benchmarks/results/*.json

# 2. Run a full production benchmark against a live multi-node cluster
python3 benchmarks/harness/run_prod_suite.py \
  --profile production \
  --control-url https://10.0.1.10:8443 \
  --ca-cert /etc/mabox/certs/ca.crt \
  --client-cert /etc/mabox/certs/client.crt \
  --client-key /etc/mabox/certs/client.key \
  --api-token "$MABOX_API_TOKEN" \
  --provider aws \
  --region ap-southeast-2 \
  --instance-type i7ie.metal-24xl \
  --virtualization l0_bare_metal \
  --hourly-price-usd 1.496 \
  --suites tti,lifecycle,remote_restore,rl_fanout,dax \
  --output benchmarks/results/2026-12-04_aws_i7ie-metal-24xl_prod.json

# 3. Render a single-machine HTML report (strictly zero cross-machine mixing)
python3 benchmarks/harness/render_report.py \
  --result benchmarks/results/2026-12-03_vultr_vbm-6c-32gb_e2286g.json \
  --output /tmp/mabox-report.html
```
