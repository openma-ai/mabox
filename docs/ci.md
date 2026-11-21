# Continuous integration

The repository uses the pinned Rust 1.100 toolchain from [rust-toolchain.toml](../rust-toolchain.toml)
and requires every Cargo command in CI to use the committed `Cargo.lock`.

## Local commands

The same commands used by GitHub Actions are available through `scripts/ci.sh`.

```bash
scripts/ci.sh all
scripts/ci.sh full
scripts/ci.sh helm
```

`all` runs formatting, compilation, Clippy, documentation, local-link checks,
the complete workspace test suite, and executable help-path smoke checks. `full` adds cargo-deny, a coverage report,
and benchmark target compilation.

The Helm job runs `helm lint`, renders single-node, cloud, and control-only
profiles, and checks the rendered cloud worker for the KVM device, privileged
isolation, worker label, and control-polling node-agent command. GitHub CI also runs
kubeconform against Kubernetes 1.37.1 schemas. It runs independently from the Rust jobs so
local development can continue without Helm installed.

For local coverage runs, install the pinned tools and LLVM support first.

```bash
cargo install cargo-deny --version 0.19.9 --locked
cargo install cargo-llvm-cov --version 0.6.19 --locked
rustup component add llvm-tools-preview
```

The coverage job uses cargo-llvm-cov 0.6.19 and requires at least 60 percent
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
