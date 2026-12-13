# Pull Request

## Summary

<!-- Describe the user-visible behavior, state/failure semantics, and security boundary. -->

- Closes #

## Paper & Artifact Provenance

- **Paper track(s)**: <!-- e.g. `ilvm`, `runtime`, `storage`, `duck`, `forge`, or `infra` -->
- **Target table / figure (if applicable)**: <!-- e.g. `runtime:Fig-3 (50-VM cold UFFD memory density)` or `N/A` -->

## ILVM-First Construction & Evidence Gate

<!-- Required for any stateful lifecycle, scheduler, fencing/reconciliation, GC, cache, or control-loop change. -->

- [ ] N/A — strictly stateless / docs / build script only
- [ ] Formal spec added/updated under `formal/ilvm/<module>.ilvm` (pinned to `formal/ilvm/ILVM_VERSION`)
- [ ] Pure Sans-I/O Rust FSM in `crates/mabox-core/src/fsm/` registered in `scripts/ci.sh` `mutants` gate
- [ ] `python3 scripts/fvdd_pr_radar.py` and FVDD mutation gate pass
- [ ] Structured evidence recorded in `formal/ilvm/evidence/<module>.json` (including any pre-merge bugs/counterexamples caught by ILVM — do not discard pre-merge catches!)
- [ ] Upstream `hrhrng/ilvm` feedback needed? (Yes -> link issue/note; No -> N/A)

## Minimal Production Deployment Experiment Gate

<!-- Required for any performance, latency, throughput, memory-density, or tuning optimization PR. -->

- [ ] N/A — correctness / docs / non-optimization change
- [ ] Controlled **OFF vs ON** ablation run on a **minimal production deployment** (real PostgreSQL `normalized` schema, `rustls` mTLS + token auth, real runtime isolation/TAP/firewall/memory guardrails, same-region remote cloud object store, same single hardware SKU & region)
- [ ] Versioned ablation JSON archived under `benchmarks/results/ablations/` and validated with `benchmarks/harness/validate_result.py`
- [ ] Hardware SKU / Kernel / Region / Object Store:
- [ ] OFF vs ON summary (`p50`/`p95`/`p99`, throughput, CPU/RAM overhead, tail/error regressions):

## Local Validation

- [ ] `scripts/ci.sh all` (or scoped checks + `python3 scripts/check_docs.py` for docs-only PRs)
