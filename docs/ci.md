# Continuous integration

The repository uses the pinned Rust 1.100 toolchain from [rust-toolchain.toml](../rust-toolchain.toml)
and requires every Cargo command in CI to use the committed `Cargo.lock`.

## Local commands

The same commands used by GitHub Actions are available through `scripts/ci.sh`.

```bash
scripts/ci.sh all
scripts/ci.sh full
scripts/ci.sh fvdd
scripts/ci.sh verify
scripts/ci.sh helm
scripts/ci.sh tla
scripts/ci.sh lean
scripts/ci.sh miri
scripts/ci.sh mutants
```

`all` runs formatting, compilation, FVDD structural purity checks (`scripts/check_fvdd.py`), Clippy, documentation, local-link checks,
the complete workspace test suite (including built-in exhaustive FSM BFS proofs, the 4-backend differential oracle, async cancel-safety tests, and all 9 Ring-4 `mabox-verify` suites: Bolero parsers, Kani symbolic mirrors, Shuttle concurrency, CrashFs power-loss recovery, Elle Write-Skew isolation checks, Live Trace Validation, Anvil-style ESR liveness, and OS/Linux kernel escape red-team contracts), and executable help-path smoke checks. `full` adds cargo-deny, a coverage report,
and benchmark target compilation.

The Helm job runs `helm lint`, renders single-node, cloud, and control-only
profiles, and checks the rendered cloud worker for the KVM device, privileged
isolation, worker label, and control-polling node-agent command. GitHub CI also runs
kubeconform against Kubernetes 1.37.1 schemas. It runs independently from the Rust jobs so
local development can continue without Helm installed.

The TLA+ formal verification job (`tla-formal-verification`, `scripts/ci.sh tla`) runs
Leslie Lamport's SANY parser and TLC model checker against all auto-discovered specifications under
[formal/tla/](../formal/tla/README.md) using a SHA-256-pinned `tla2tools.jar` release. It
verifies both that every hardened model passes with zero invariant, liveness, or deadlock
violations and that every pre-fix regression configuration reproduces its counterexample.
Like `helm`, it runs as an independent parallel CI job so local Rust development does not
require a JVM installed.

The Lean 4 formal verification job (`lean4-formal-verification`, `scripts/ci.sh lean`)
downloads a SHA-256-pinned Lean 4 `v4.16.0` toolchain, proves all 21 unbounded theorems under
[formal/lean/](../formal/lean/MaboxProofs.lean) with zero `sorryAx` and zero custom axioms,
confirms anti-vacuity by rejecting `NegativeCheck.lean`, and executes 4,000-vector Differential
Random Testing (DRT) comparing the Rust pure policy core (`crates/mabox-core/src/fsm/policy.rs`)
bit-for-bit against the Lean 4 executable oracle.

The Miri UB gate (`miri-ub-check`, `scripts/ci.sh miri`) runs Rust Nightly Miri with strict
Stacked Borrows and leak detection over `mabox-core`, `mabox-protocol`, and `mabox-verify`
Kani mirror harnesses. The mutation testing gate (`fvdd-mutants-core`, `scripts/ci.sh mutants`)
runs `cargo-mutants` over the core policy, tunnel, and guest-VFS FSMs to prove every mutated
security guard is killed by tests.

Nightly and manual deep verification runs in `.github/workflows/fvdd-deep.yml`, covering
coverage-guided `Bolero` + `libFuzzer` parser fuzzing, `Kani` bounded symbolic model checking,
full `.cargo/mutants.toml` mutation testing across all 8 FSM/isolation files, and live
PostgreSQL 16 normalized-schema repository TCK tests. All numbered invariants are tracked in
[formal/invariants.md](../formal/invariants.md) and [ADR-017](adr/ADR-017-fvdd-sans-io-core-and-verification-matrix.md).

For local coverage runs, install the pinned tools and LLVM support first.

```bash
cargo install cargo-deny --version 0.19.9 --locked
cargo install cargo-llvm-cov --version 0.9.2 --locked
rustup component add llvm-tools-preview
```

The coverage job uses cargo-llvm-cov 0.9.2 and requires at least 60 percent
line coverage. The generated LCOV file is uploaded as the `mabox-coverage`
workflow artifact.

The dependency job uses cargo-deny 0.19.9 and checks advisories, licenses,
registry and Git sources, and duplicate or wildcard dependencies.

## Privileged Firecracker lane

`.github/workflows/kvm-integration.yml` is manual-only. It targets a trusted
self-hosted runner labeled `self-hosted`, `linux`, and `kvm`. The dispatch form
requires paths to the Firecracker binary, guest kernel, guest rootfs, and a
writable state directory. The workflow preflights `/dev/kvm` and all artifacts
before running the ignored vertical-slice test. It only executes from the
protected `main` ref.

The privileged workflow never runs on pull requests. A missing KVM device or
Firecracker artifact is a hard failure and cannot select a weaker runtime. The
integration command writes preflight fingerprints, latency evidence, and raw
logs under `target/evidence`. The workflow uploads that directory as
`mabox-firecracker-evidence` for every run.

The repository also includes `scripts/gke-e2e.sh` and the manual-only
`.github/workflows/cloud-e2e.yml` for a real cloud-profile check. It is not
part of pull-request CI because it provisions a billable GKE cluster. The
workflow uses GitHub OIDC workload identity, requires published image
references and an S3-compatible endpoint, cleans up the temporary cluster by
default, and records Helm, pod, health, lifecycle, checkpoint/fork, audit, and
exec evidence.
