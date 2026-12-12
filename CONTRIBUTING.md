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

Pull requests should explain the user-visible behavior, the security boundary, the state and failure semantics, and the tests that cover them.

## Performance and optimization experiment gate

Any pull request that introduces a performance, latency, throughput, memory-density, or auto-tuning optimization **must** be validated with a controlled **OFF vs ON** experiment on a **minimal production deployment** before merge (aligned with [AGENTS.md](AGENTS.md) §1 and [benchmarks/METHODOLOGY.md](benchmarks/METHODOLOGY.md)).

### Minimal production deployment baseline

Unit tests and synthetic microbenchmarks are useful for local sanity and regression guards, but they are **not** sufficient on their own to justify merging optimization complexity or configuration knobs. Optimization PRs must measure end-to-end behavior on a real minimal production stack:

- **Control plane**: Real PostgreSQL (`normalized` schema) with `rustls` mTLS and API token authentication (never `MemoryStore`, `FileStore`, `LsmStore`, or plaintext unauthenticated loopback).
- **Worker & isolation**: Real target runtime isolation (for example, Linux KVM Firecracker, `mabox-ublk`, `mabox-uffd`, `mabox-vfs`, `crun`, or `gVisor`) with TAP networking, active firewall/IMDS rules, and memory guardrails enabled.
- **Durable storage**: Real same-region remote cloud object store (`s3`, `r2`, or `gcs`) rather than local-disk mocks.
- **Controlled OFF vs ON ablation**: Run both baseline (`OFF`) and candidate (`ON`) on the **same single hardware SKU and region** against realistic end-to-end workloads, and include in the PR description:
  - Hardware SKU, kernel version, cloud region, and object-store pairing;
  - Exact workload and toggle/baseline commit;
  - `p50` / `p95` / `p99` latency, throughput, host CPU/memory overhead, and failure/tail regressions;
  - Evidence of strict Pareto improvement (or an explicit quantitative trade-off justification when a bounded trade-off is accepted).

Use conventional commit subjects when possible, for example `feat(runtime): add pause protocol` or `fix(storage): preserve checkpoint references`.

Contributors agree to the Developer Certificate of Origin by adding a `Signed-off-by` line to each commit.
