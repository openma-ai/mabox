# Minimal Production Deployment Ablation Archive (`benchmarks/results/ablations/`)

This directory archives controlled **OFF vs ON** end-to-end ablation JSON files for every performance, latency, throughput, memory-density, and auto-tuning optimization PR in `mabox` (per [`../../../CONTRIBUTING.md`](../../../CONTRIBUTING.md) and [`../../METHODOLOGY.md`](../../METHODOLOGY.md)).

## Naming & Validation Contract

- **File naming**: `<YYYY-MM-DD>_issue-<num>_<slug>.json` (for example, `2026-12-12_issue-103_uffdio-continue-shared-memfd.json`).
- **Baseline reference**: Every ablation must record the exact baseline commit/tag (`baseline_ref`, e.g., `v0.1.0` or parent `main` SHA) and link back to the corresponding full-stack baseline in [`../README.md`](../README.md).
- **Mandatory production checks**: Runs labeled `"profile": "production"` must satisfy all 7 checks in [`../../METHODOLOGY.md`](../../METHODOLOGY.md) and pass:
  ```bash
  python3 benchmarks/harness/validate_result.py benchmarks/results/ablations/<file>.json
  ```

## Multi-Paper Provenance Metadata

Because `mabox` supports multiple independent research papers (`ilvm`, `runtime`, `storage`, `duck`, `forge`), every archived ablation JSON should include a top-level `paper_provenance` block (or equivalent metadata in `notes`/`metadata`):

```json
{
  "paper_tracks": ["runtime"],
  "issue": 103,
  "pr": 0,
  "baseline_ref": "v0.1.0",
  "candidate_sha": "<git-sha>",
  "target_figure_or_table": "runtime:Fig-4 (50-VM cold UFFD memory sharing OFF vs ON)",
  "hardware_sku": "<single-sku-name>",
  "kernel_version": "<uname -r>",
  "region": "<cloud-region>",
  "object_store": "<same-region-s3-r2-gcs>",
  "repro_command": "<exact-command>"
}
```

## Non-Negotiable Rules

1. **Same hardware SKU, same region, same workload**: Never compare `OFF` on one machine/cloud against `ON` on another.
2. **Report tails and overhead, not just averages**: Always record `p50`, `p95`, `p99`, throughput, host CPU/RAM overhead, and any failure or tail regressions.
3. **Never delete negative or neutral ablations**: If an optimization does not show strict Pareto improvement on minimal production hardware, archive the result and note why the approach was rejected or deferred.
