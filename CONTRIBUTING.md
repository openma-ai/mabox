# Contributing to mabox

## Before opening a change

1. Read the relevant ADR and RFC.
2. Open an issue for a user-visible feature or an architectural change.
3. Keep one pull request focused on one capability.
4. Add tests for behavior and failure paths.

Architectural changes use an RFC before implementation. An ADR records the decision after the discussion is settled.

## Local checks

```bash
scripts/ci.sh all
```

Before a release or dependency update, run `scripts/ci.sh full`. It adds
cargo-deny, LCOV coverage with the 60 percent line baseline, and benchmark
target compilation. The privileged Firecracker workflow is manual-only on a
trusted Linux/KVM runner. See [docs/ci.md](docs/ci.md) for its inputs.

Changes that touch the runtime also need an integration-test plan. Tests requiring KVM or Firecracker belong in the privileged CI lane.

## Pull requests

Fill out [`.github/pull_request_template.md`](.github/pull_request_template.md) on every pull request. Pull requests should explain the user-visible behavior, the security boundary, the state and failure semantics, paper/artifact provenance where applicable, and the tests that cover them.

## ILVM-first construction and empirical feedback loop

Stateful core code in `mabox` strongly depends on **ILVM** (Formal-Verification-Driven Development, aligned with [ADR-018](docs/adr/ADR-018-fvdd-sans-io-core-and-verification-matrix.md)) and maintains a structured two-way feedback loop with upstream ILVM (`hrhrng/ilvm`, pinned in [`formal/ilvm/ILVM_VERSION`](formal/ilvm/ILVM_VERSION)):

1. **Model and verify in ILVM first**: Any non-trivial stateful lifecycle, scheduling, fencing/reconciliation, GC, cache, or adaptive control-loop change must define its state machine, safety invariants (`INV-S*`), and liveness invariants (`INV-L*`) in `formal/ilvm/<module>.ilvm` before or alongside implementing the pure Sans-I/O Rust kernel in `crates/mabox-core/src/fsm/`.
2. **Close the refinement and mutation gates**: Keep the Rust FSM strictly pure (zero I/O, zero wall-clock nondeterminism), register every new core FSM file in `scripts/ci.sh`'s `mutants` gate, and pass `scripts/fvdd_pr_radar.py` plus the FVDD mutation gate with no surviving core-transition mutants.
3. **Record machine-readable verification evidence (never discard pre-merge catches)**: Update `formal/ilvm/evidence/<module>.json` following [`formal/ilvm/evidence/README.md`](formal/ilvm/evidence/README.md), capturing pre-merge bugs/counterexamples caught by ILVM, hardware-escaped bugs, solver timings, mutant-kill counts, and multi-paper `paper_tracks` tags. Roll up these snapshots back to `hrhrng/ilvm` (`benchmarks/oss_eval/mabox/`) and file minimal `.ilvm` reproducer issues upstream whenever modeling hits an ILVM gap.

## Performance and optimization experiment gate

Any pull request that introduces a performance, latency, throughput, memory-density, or auto-tuning optimization **must** be validated with a controlled **OFF vs ON** experiment on a **minimal production deployment** before merge (aligned with [AGENTS.md](AGENTS.md) §1 and [benchmarks/METHODOLOGY.md](benchmarks/METHODOLOGY.md)).

### Minimal production deployment baseline

Unit tests and synthetic microbenchmarks are useful for local sanity and regression guards, but they are **not** sufficient on their own to justify merging optimization complexity or configuration knobs. Optimization PRs must measure end-to-end behavior on a real minimal production stack and archive the result under [`benchmarks/results/ablations/`](benchmarks/results/ablations/README.md):

- **Control plane**: Real PostgreSQL (`normalized` schema) with `rustls` mTLS and API token authentication (never `MemoryStore`, `FileStore`, `LsmStore`, or plaintext unauthenticated loopback).
- **Worker & isolation**: Real target runtime isolation (for example, Linux KVM Firecracker, `mabox-ublk`, `mabox-uffd`, `mabox-vfs`, `crun`, or `gVisor`) with TAP networking, active firewall/IMDS rules, and memory guardrails enabled.
- **Durable storage**: Real same-region remote cloud object store (`s3`, `r2`, or `gcs`) rather than local-disk mocks.
- **Controlled OFF vs ON ablation**: Run both baseline (`OFF`) and candidate (`ON`) on the **same single hardware SKU and region** against realistic end-to-end workloads, validate the archived JSON with `benchmarks/harness/validate_result.py`, and include in the PR description:
  - Hardware SKU, kernel version, cloud region, object-store pairing, and `paper_tracks` provenance;
  - Exact workload, baseline commit/tag, and reproduction command;
  - `p50` / `p95` / `p99` latency, throughput, host CPU/memory overhead, and failure/tail regressions;
  - Evidence of strict Pareto improvement (or an explicit quantitative trade-off justification when a bounded trade-off is accepted).

Use conventional commit subjects when possible, for example `feat(runtime): add pause protocol` or `fix(storage): preserve checkpoint references`.

Contributors agree to the Developer Certificate of Origin by adding a `Signed-off-by` line to each commit.
