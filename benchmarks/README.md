# Mabox Benchmarks

This directory is the single source of truth for Mabox benchmark methodology, verified competitor/hardware baselines, production benchmark harnesses, and archived raw results.

## Directory Layout

- [`METHODOLOGY.md`](METHODOLOGY.md): Hard contract for **production-grade** benchmark runs, external US public-internet vantage alignment, true first-exec TTI rules, workload definitions, and strict anti-mixing rules.
- [`PROD_BENCHMARK_AUDIT_2026-12-04.md`](PROD_BENCHMARK_AUDIT_2026-12-04.md): Complete 6-ecosystem coverage audit and mandatory pre-flight checklist.
- [`baselines/competitors.json`](baselines/competitors.json): Dated, source-linked reference data for sandbox & CI providers (ComputeSDK live weighted scores, StarSling `fio`, CPU class, runtime, pricing).
- [`baselines/hardware.json`](baselines/hardware.json): Dated cloud and bare-metal host catalog (CPU generation, virtualization level `L0` vs `L1`, NVMe, live pricing).
- [`schema/result.schema.json`](schema/result.schema.json): Canonical JSON schema for every file under `results/`.
- [`harness/run_all_ecosystems.py`](harness/run_all_ecosystems.py): **Canonical external US public-internet runner** covering **all 6 public benchmark ecosystems** (`computesdk` 7 weighted suites + weekly composite, `starsling` 4C/8G HPC, `runson` 8C/16G CI, `forkrl` 1→16/32 GRPO + host RSS/PSS `smaps_rollup`, `frigazzz` 20-turn audit + cold S3 UFFD 2G/8G + 75% saturation, and `parity` multi-shape + PR #65 cross-tier `RestoreMode`).
- [`harness/run_prod_suite.py`](harness/run_prod_suite.py): Focused core production runner (`tti`, `exec_rtt`, `remote_restore`, `rl_fanout`) with O(1) `op: "get"`, zero-DB Edge Proxy support, `wait_checkpoint_durable`, and fail-closed public vantage preflight.
- [`harness/computesdk_mabox_provider.ts`](harness/computesdk_mabox_provider.ts): Zero-dependency ComputeSDK provider adapter wired directly into unmodified upstream [`computesdk/benchmarks`](https://github.com/computesdk/benchmarks) over public HTTPS/TLS + Bearer Token + Zero-DB Edge Data Plane.
- [`harness/validate_result.py`](harness/validate_result.py): Enforces schema validity, 7/7 production compliance, optional `--require-public-internet` / `--max-client-rtt-ms` gates, and zero cross-machine mixing.
- [`harness/render_report.py`](harness/render_report.py): Renders a single-machine HTML comparison report strictly from one `results/*.json` file plus `baselines/competitors.json`.
- [`results/README.md`](results/README.md): Index of all recorded runs, honestly tagged `production` vs `exploratory`.

## Non-Negotiable Rules

1. **Full-stack production deployment (`7/7` checks ON)**: Deploy via [`../deploy/production/README.md`](../deploy/production/README.md) (PG17 TLS `normalized`, internal CN-mTLS PKI, `mabox-control-server`, `mabox-edge-proxy`, public Caddy HTTPS/TLS 1.3 `:443`, RAID-0 NVMe XFS `reflink=1`, Golden Snapshot, TAP pool + `nftables`, 85%/75% guardrails, real S3/GCS, Peer CAS).
2. **External US public-internet client (NEVER local overseas laptops or in-VPC loopback)**: Run benchmarks from a separate US cloud VM (e.g. AWS `us-east-2` Ohio, Vultr `ewr` outside VPC, or GitHub Actions `ubuntu-24.04`) hitting `https://<public-domain-or-ip>` — matching ComputeSDK's Northern Virginia Namespace runners and StarSling's Azure US runners (`<= 80 ms` public HTTPS RTT enforced).
3. **True first-exec TTI everywhere**: Every create, boot, resume, restore, and fork measurement MUST be timed until the first in-guest `exec` returns `exit_code == 0` — never stop at Firecracker `InstanceStart` / `observed == Running`.
4. **One machine = one result = one pricing ledger**: Never mix numbers across clouds, CPU generations, or `L0 bare metal` vs `L1 nested KVM` in the same report column.
5. **Always archive raw JSON before cleanup**: Destroy all temporary cloud resources immediately after saving verified JSON under `results/`.

## Quick Commands

```bash
# 1. Validate all archived results and baselines
python3 benchmarks/harness/validate_result.py benchmarks/results/*.json

# 2. Bootstrap the external US public benchmark client VM (installs Node 24, pnpm,
#    clones unmodified computesdk/benchmarks, wires mabox provider, checks public RTT <= 80ms)
sudo \
  MABOX_PUBLIC_URL=https://bench.mabox.dev \
  deploy/production/setup-bench-client.sh

# 3. Run ALL 6 public benchmark ecosystems from the external US public client
python3 benchmarks/harness/run_all_ecosystems.py \
  --profile production \
  --assert-all-prod-checks \
  --public-url https://bench.mabox.dev \
  --api-token "$MABOX_CONTROL_API_TOKEN" \
  --client-network-origin public_internet \
  --client-region us-east-2 \
  --client-provider aws-external-us \
  --node-a node-l0-a \
  --node-b node-l0-b \
  --provider aws \
  --region us-east-1 \
  --instance-type i7ie.metal-24xl \
  --virtualization l0_bare_metal \
  --cpu-model "Intel Xeon 8488C (Sapphire Rapids)" \
  --vcpus 96 \
  --memory-gib 768 \
  --local-nvme "8x7.5TB Nitro NVMe RAID-0 XFS reflink=1" \
  --object-store-provider s3 \
  --object-store-bucket mabox-prod-cas \
  --pricing-model 1yr_ri_no_upfront \
  --hourly-price-usd 4.78 \
  --ecosystems computesdk,starsling,runson,forkrl,frigazzz,parity \
  --run-saturation \
  --output benchmarks/results/2026-12-06_aws_i7ie-metal-24xl_all6_prod.json

# 4. Enforce strict public-internet + US RTT validation on new production results
python3 benchmarks/harness/validate_result.py \
  --require-public-internet \
  --max-client-rtt-ms 80 \
  benchmarks/results/2026-12-06_aws_i7ie-metal-24xl_all6_prod.json

# 5. Render a single-machine HTML report (strictly zero cross-machine mixing)
python3 benchmarks/harness/render_report.py \
  --result benchmarks/results/2026-12-03_vultr_vbm-6c-32gb_e2286g.json \
  --output /tmp/mabox-report.html
```
