#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

usage() {
    cat <<'EOF'
Usage: scripts/ci.sh <command>

Core commands
  fmt             Check rustfmt output
  check           Compile all workspace targets with the lockfile
  lint            Run Clippy with warnings denied
  docs            Validate local Markdown links and build Rust docs
  test            Run all workspace tests and doctests
  smoke           Compile and exercise native executable help paths
  scripts         Syntax-check shell and Python helper scripts
  fvdd            Enforce FVDD Sans-I/O purity, invariants ledger, Lean 4 & TLA+ pairing
  radar           Run FVDD PR implicit-state-machine diff radar
  verify          Run Ring-4 mabox-verify suites (Bolero, Shuttle, CrashFs, Elle, DST, ESR, red-team)
  dst-swarm       Run high-seed deterministic Swarm simulation over all pure FSMs
  helm            Lint, render, and preflight Helm profiles
  tla             Run SANY + TLC formal verification over all TLA+ models
  lean            Run Lean 4 unbounded proofs, anti-vacuity check, and Rust<->Lean DRT
  miri            Run Miri UB and Stacked Borrows checks on core, protocol, and Kani mirrors
  mutants         Run cargo-mutants mutation gate across all core stateful FSM modules
  mutants-full    Run cargo-mutants across all files configured in .cargo/mutants.toml
  bench           Compile benchmark targets without running them
  all             Run every core command

Extended commands
  audit           Run cargo-deny advisory, license, source, and ban checks
  coverage        Generate an LCOV report with cargo-llvm-cov
  integration     Run Linux/KVM Firecracker test and write evidence
  gke-e2e         Run the opt-in GKE cloud-profile E2E
  full            Run core checks, audit, coverage, and benchmark compilation
EOF
}

require_command() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "missing required command: $1" >&2
        exit 1
    fi
}

fmt() {
    cargo fmt --all -- --check
}

check() {
    cargo check --workspace --all-targets --all-features --locked
}

lint() {
    python3 scripts/check_fvdd.py
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
}

docs() {
    python3 scripts/check_docs.py
    cargo doc --workspace --all-features --no-deps --locked
}

test() {
    cargo test --workspace --all-targets --all-features --locked
}

smoke() {
    cargo run -p mabox-cli --bin mabox --all-features --locked -- --help >/dev/null
    cargo run -p mabox-cli --bin mabox --all-features --locked -- doctor --json >/dev/null
    cargo run -p mabox-daemon --all-features --locked -- --help >/dev/null
    cargo run -p mabox-dcs --bin mabox-dcs --all-features --locked -- --help >/dev/null
    cargo run -p mabox-node --bin mabox-node-agent --all-features --locked -- --help >/dev/null
}

scripts() {
    bash -n scripts/*.sh deploy/production/*.sh deploy/postgres/*.sh
    python3 -m py_compile scripts/*.py benchmarks/harness/*.py deploy/postgres/*.py
    python3 scripts/check_fvdd.py
}

fvdd() {
    python3 scripts/check_fvdd.py
}

radar() {
    python3 scripts/fvdd_pr_radar.py "$@"
}

verify() {
    cargo test --locked -p mabox-verify
}

dst_swarm() {
    cargo test --release --locked -p mabox-verify --test dst_swarm -- --nocapture
}

helm_chart() {
    require_command helm
    mkdir -p target/helm
    helm lint deploy/helm/mabox -f deploy/helm/mabox/values.single-node.yaml
    helm lint deploy/helm/mabox \
        -f deploy/helm/mabox/values.cloud.yaml \
        --set storage.objectStore.endpoint=https://object.example.invalid \
        --set-string postgresql.password=ci-render-only-password \
        --set-string storage.nodeRegistrationToken=ci-node-registration-token \
        --set-string storage.controlApiToken=ci-control-api-token
    helm lint deploy/helm/mabox -f deploy/helm/mabox/values.control-only.yaml
    helm template mabox-single deploy/helm/mabox \
        -f deploy/helm/mabox/values.single-node.yaml \
        > target/helm/single-node.yaml
    helm template mabox-cloud deploy/helm/mabox \
        -f deploy/helm/mabox/values.cloud.yaml \
        --set storage.objectStore.endpoint=https://object.example.invalid \
        --set-string postgresql.password=ci-render-only-password \
        --set-string storage.nodeRegistrationToken=ci-node-registration-token \
        --set-string storage.controlApiToken=ci-control-api-token \
        > target/helm/cloud.yaml
    helm template mabox-cloud-external-pg deploy/helm/mabox \
        -f deploy/helm/mabox/values.cloud.yaml \
        --set storage.objectStore.endpoint=https://storage.googleapis.com \
        --set storage.objectStore.provider=gcs \
        --set postgresql.enabled=false \
        --set-string storage.existingSecret=mabox-control-credentials \
        --set-string storage.databaseSchema=normalized \
        --set-string storage.databaseCaSecret=mabox-database-ca \
        > target/helm/cloud-external-pg.yaml
    helm template mabox-control deploy/helm/mabox \
        -f deploy/helm/mabox/values.control-only.yaml \
        > target/helm/control-only.yaml
    helm template mabox-object deploy/helm/mabox \
        -f deploy/helm/mabox/values.cloud.yaml \
        --set storage.backend=object \
        --set storage.objectStore.provider=s3 \
        --set storage.objectStore.endpoint=https://object.example.invalid \
        --set-string postgresql.password=ci-render-only-password \
        --set-string storage.nodeRegistrationToken=ci-node-registration-token \
        --set-string storage.controlApiToken=ci-control-api-token \
        > target/helm/object.yaml
    if helm template mabox-invalid-object deploy/helm/mabox \
        -f deploy/helm/mabox/values.cloud.yaml \
        --set storage.backend=object \
        --set-string storage.objectStore.endpoint= \
        --set-string postgresql.password=ci-render-only-password \
        --set-string storage.nodeRegistrationToken=ci-node-registration-token \
        --set-string storage.controlApiToken=ci-control-api-token \
        >/dev/null 2>&1; then
        echo "object backend without endpoint unexpectedly rendered" >&2
        exit 1
    fi
    helm template mabox-cloud-jsonb deploy/helm/mabox \
        -f deploy/helm/mabox/values.cloud.yaml \
        --set storage.objectStore.endpoint=https://object.example.invalid \
        --set-string postgresql.password=ci-render-only-password \
        --set-string storage.nodeRegistrationToken=ci-node-registration-token \
        --set-string storage.controlApiToken=ci-control-api-token \
        --set-string storage.databaseSchema=jsonb \
        > target/helm/cloud-jsonb.yaml
    helm template mabox-cloud-local deploy/helm/mabox \
        -f deploy/helm/mabox/values.cloud.yaml \
        --set storage.backend=local \
        --set-string storage.objectStore.endpoint= \
        --set-string postgresql.password=ci-render-only-password \
        --set-string storage.nodeRegistrationToken=ci-node-registration-token \
        --set-string storage.controlApiToken=ci-control-api-token \
        > target/helm/cloud-local.yaml
    helm template mabox-cloud-shared-posix deploy/helm/mabox \
        -f deploy/helm/mabox/values.cloud.yaml \
        --set storage.backend=object \
        --set storage.objectStore.provider=file \
        --set storage.objectStore.endpoint=file:///mnt/shared/mabox-cas \
        --set-string storage.objectStore.bucket= \
        --set-string artifacts.allowedRootfsDirs=/mnt/shared/images \
        --set-string postgresql.password=ci-render-only-password \
        --set-string storage.nodeRegistrationToken=ci-node-registration-token \
        --set-string storage.controlApiToken=ci-control-api-token \
        > target/helm/cloud-shared-posix.yaml
    scripts/helm-preflight.sh target/helm/cloud.yaml
    scripts/helm-preflight.sh target/helm/cloud-external-pg.yaml
    scripts/helm-preflight.sh target/helm/cloud-local.yaml
    scripts/helm-preflight.sh target/helm/cloud-shared-posix.yaml
    grep -Fq 'value: "object"' target/helm/object.yaml
    grep -Fq 'value: "https://object.example.invalid"' target/helm/object.yaml
    grep -Fq 'value: "local"' target/helm/cloud-local.yaml
    grep -Fq 'value: "file:///mnt/shared/mabox-cas"' target/helm/cloud-shared-posix.yaml
    grep -Fq 'name: MABOX_ALLOWED_ROOTFS_DIRS' target/helm/cloud-shared-posix.yaml
    grep -Fq 'value: "/mnt/shared/images"' target/helm/cloud-shared-posix.yaml
    grep -Fq 'name: MABOX_DATABASE_SCHEMA' target/helm/cloud.yaml
    grep -Fq 'value: "normalized"' target/helm/cloud.yaml
    grep -Fq 'value: "jsonb"' target/helm/cloud-jsonb.yaml
    grep -Fq 'name: mabox-control-credentials' target/helm/cloud-external-pg.yaml
    grep -Fq 'value: "normalized"' target/helm/cloud-external-pg.yaml
    grep -Fq 'name: MABOX_DATABASE_CA_FILE' target/helm/cloud-external-pg.yaml
    grep -Fq 'secretName: mabox-database-ca' target/helm/cloud-external-pg.yaml
    if command -v kubeconform >/dev/null 2>&1; then
        kubeconform -strict -summary -kubernetes-version 1.37.1 \
            target/helm/single-node.yaml target/helm/cloud.yaml target/helm/cloud-jsonb.yaml \
            target/helm/cloud-external-pg.yaml \
            target/helm/cloud-local.yaml target/helm/cloud-shared-posix.yaml \
            target/helm/control-only.yaml \
            target/helm/object.yaml
    else
        echo "kubeconform not installed; skipping Kubernetes schema validation"
    fi
}

tla() {
    scripts/verify-tla.sh
    scripts/verify-tla.sh --reproduce-bugs
}

lean() {
    scripts/verify-lean.sh
}

miri() {
    cargo +nightly miri test --locked -p mabox-core --lib -- \
        --skip exhaustive_bfs --skip queue_membership_and_evictions_match_the_resident_set
    cargo +nightly miri test --locked -p mabox-protocol --lib
    cargo +nightly miri test --locked -p mabox-verify --test kani_proofs
}

mutants() {
    local base_ref="${MABOX_MUTANTS_BASE:-}"
    local shard_spec=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --base)
                if [[ $# -lt 2 ]]; then
                    echo "mutants: --base requires a git ref" >&2
                    exit 2
                fi
                base_ref="$2"
                shift 2
                ;;
            --shard)
                if [[ $# -lt 2 ]]; then
                    echo "mutants: --shard requires a k/n spec" >&2
                    exit 2
                fi
                shard_spec="$2"
                shift 2
                ;;
            *)
                echo "mutants: unknown argument: $1" >&2
                exit 2
                ;;
        esac
    done

    local registered_files=(
        "crates/mabox-core/src/fsm/buildkit_sandbox.rs"
        "crates/mabox-core/src/fsm/checkpoint/exchange.rs"
        "crates/mabox-core/src/fsm/checkpoint/lifecycle.rs"
        "crates/mabox-core/src/fsm/checkpoint/peer_fetch.rs"
        "crates/mabox-core/src/fsm/checkpoint/tier2_writeback.rs"
        "crates/mabox-core/src/fsm/checkpoint/upload_queue.rs"
        "crates/mabox-core/src/fsm/checkpoint/volatile_cache.rs"
        "crates/mabox-core/src/fsm/evacuate_hydrate.rs"
        "crates/mabox-core/src/fsm/flat_rootfs_gc.rs"
        "crates/mabox-core/src/fsm/guest_vfs/bridge.rs"
        "crates/mabox-core/src/fsm/guest_vfs/service_proc.rs"
        "crates/mabox-core/src/fsm/mesh.rs"
        "crates/mabox-core/src/fsm/node/dormant.rs"
        "crates/mabox-core/src/fsm/node/erofs.rs"
        "crates/mabox-core/src/fsm/node/gpu_checkpoint.rs"
        "crates/mabox-core/src/fsm/node/instance_lifecycle.rs"
        "crates/mabox-core/src/fsm/node/post_restore_admission.rs"
        "crates/mabox-core/src/fsm/node/preemption.rs"
        "crates/mabox-core/src/fsm/node/resource_pool.rs"
        "crates/mabox-core/src/fsm/node/vz_slots.rs"
        "crates/mabox-core/src/fsm/node/worker.rs"
        "crates/mabox-core/src/fsm/node/zram.rs"
        "crates/mabox-core/src/fsm/persistence/dcs_fencing.rs"
        "crates/mabox-core/src/fsm/persistence/group_commit.rs"
        "crates/mabox-core/src/fsm/persistence/quorum_wal.rs"
        "crates/mabox-core/src/fsm/persistence/schema_migration.rs"
        "crates/mabox-core/src/fsm/pg_notify.rs"
        "crates/mabox-core/src/fsm/policy.rs"
        "crates/mabox-core/src/fsm/postgres_ha.rs"
        "crates/mabox-core/src/fsm/rollout.rs"
        "crates/mabox-core/src/fsm/sandbox.rs"
        "crates/mabox-core/src/fsm/service/control.rs"
        "crates/mabox-core/src/fsm/service/keepalive_pool.rs"
        "crates/mabox-core/src/fsm/service/rate_limit.rs"
        "crates/mabox-core/src/fsm/service/relay.rs"
        "crates/mabox-core/src/fsm/shim/lifecycle.rs"
        "crates/mabox-core/src/fsm/shim/supervisor.rs"
        "crates/mabox-core/src/fsm/template_build.rs"
        "crates/mabox-core/src/fsm/tunnel/dormant_routing.rs"
        "crates/mabox-core/src/fsm/tunnel/drain.rs"
        "crates/mabox-core/src/fsm/tunnel/parking.rs"
        "crates/mabox-core/src/fsm/tunnel/session.rs"
        "crates/mabox-core/src/fsm/tunnel/stream_flow.rs"
        "crates/mabox-core/src/fsm/ublk_gen_roll.rs"
        "crates/mabox-core/src/fsm/ublk_uffd.rs"
        "crates/mabox-core/src/fsm/vfs/cache.rs"
        "crates/mabox-core/src/fsm/vfs/fence.rs"
        "crates/mabox-core/src/fsm/vfs/inode_table.rs"
        "crates/mabox-core/src/fsm/vfs/pmem_slab.rs"
        "crates/mabox-core/src/fsm/vfs/staging.rs"
        "crates/mabox-core/src/fsm/volume.rs"
        "crates/mabox-core/src/fsm/workspace.rs"
    )

    local target_files=()
    local f
    if [[ -n "$base_ref" ]] && git rev-parse --verify "${base_ref}^{commit}" >/dev/null 2>&1; then
        local changed_list=""
        if ! changed_list="$(git diff --name-only "${base_ref}...HEAD" 2>/dev/null)"; then
            changed_list="$(git diff --name-only "${base_ref}..HEAD")"
        fi
        for f in "${registered_files[@]}"; do
            if printf '%s\n' "$changed_list" | grep -Fxq "$f"; then
                target_files+=("$f")
            fi
        done
        if [[ ${#target_files[@]} -eq 0 ]]; then
            echo "FVDD mutation gate: 0 registered FSM modules modified relative to ${base_ref}; running mabox-core --lib baseline tests."
            cargo test --locked -p mabox-core --lib
            return 0
        fi
        echo "FVDD mutation gate: mutating ${#target_files[@]} modified FSM module(s) relative to ${base_ref}:"
        printf '  - %s\n' "${target_files[@]}"
    else
        target_files=("${registered_files[@]}")
    fi

    if ! command -v cargo-mutants >/dev/null 2>&1 && [[ -x "$ROOT_DIR/target/tools/mutants-native/bin/cargo-mutants" ]]; then
        export PATH="$ROOT_DIR/target/tools/mutants-native/bin:$PATH"
    fi
    require_command cargo-mutants
    mkdir -p target/mutants-core

    local file_args=()
    for f in "${target_files[@]}"; do
        file_args+=(--file "$f")
    done
    local extra_args=()
    if [[ -n "$shard_spec" ]]; then
        extra_args+=(--shard "$shard_spec")
    fi

    # Use a relative CARGO_TARGET_DIR so each cargo-mutants worker scratch tree
    # compiles into its own isolated target/ directory even if ~/.cargo/config.toml
    # sets a shared build.target-dir.
    CARGO_TARGET_DIR=target cargo mutants \
        --no-config \
        -j 4 \
        --package mabox-core \
        --exclude-re 'impl.*Display for' \
        --exclude-re 'fn fmt\(' \
        --exclude-re 'fn as_str\(' \
        "${file_args[@]}" \
        ${extra_args[@]+"${extra_args[@]}"} \
        --output target/mutants-core \
        -- --lib --locked
}

mutants_full() {
    if ! command -v cargo-mutants >/dev/null 2>&1 && [[ -x "$ROOT_DIR/target/tools/mutants-native/bin/cargo-mutants" ]]; then
        export PATH="$ROOT_DIR/target/tools/mutants-native/bin:$PATH"
    fi
    require_command cargo-mutants
    mkdir -p target/mutants-full
    CARGO_TARGET_DIR=target cargo mutants \
        -j 4 \
        --package mabox-core \
        --output target/mutants-full \
        -- --locked
}

bench() {
    cargo bench --workspace --all-features --locked --no-run
}

audit() {
    require_command cargo-deny
    cargo deny check advisories bans licenses sources
}

coverage() {
    require_command cargo-llvm-cov
    # cargo-llvm-cov 0.9.2+ is required with rustc 1.100: Cargo's v2 build-dir
    # layout places test binaries under target/**/build/*/out/, and 0.6.x does
    # not find those objects, under-reporting line coverage (about 14% vs 62%).
    mkdir -p target/coverage
    cargo llvm-cov --workspace --all-features --all-targets --locked \
        --fail-under-lines 60 \
        --lcov --output-path target/coverage/lcov.info
}

integration() {
    mkdir -p target/evidence
    scripts/kvm-preflight.sh 2>&1 | tee target/evidence/kvm-preflight.log
    local log_path="target/evidence/firecracker-e2e.log"
    cargo test -p mabox-node --test firecracker_vertical_slice --locked -- \
        --ignored --nocapture 2>&1 | tee "$log_path"
    python3 - "$log_path" "target/evidence/firecracker-e2e.json" <<'PY'
import json
import sys
from pathlib import Path

log_path = Path(sys.argv[1])
out_path = Path(sys.argv[2])
prefix = "mabox_firecracker_vertical_slice "
for line in log_path.read_text(encoding="utf-8").splitlines():
    if prefix in line:
        payload = line.split(prefix, 1)[1].strip()
        evidence = json.loads(payload)
        evidence["status"] = "passed"
        out_path.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        break
else:
    raise SystemExit("Firecracker test passed without emitting its JSON evidence record")
PY
}

gke_e2e() {
    scripts/gke-e2e.sh
}

core() {
    fmt
    check
    lint
    docs
    test
    smoke
    scripts
}

command_name="${1:-all}"
case "$command_name" in
    fmt) fmt ;;
    check) check ;;
    lint) lint ;;
    docs) docs ;;
    test) test ;;
    smoke) smoke ;;
    scripts) scripts ;;
    fvdd) fvdd ;;
    radar)
        shift || true
        radar "$@"
        ;;
    verify) verify ;;
    dst-swarm) dst_swarm ;;
    helm) helm_chart ;;
    tla) tla ;;
    lean) lean ;;
    miri) miri ;;
    mutants)
        shift || true
        mutants "$@"
        ;;
    mutants-full) mutants_full ;;
    bench) bench ;;
    audit) audit ;;
    coverage) coverage ;;
    integration) integration ;;
    gke-e2e) gke_e2e ;;
    all) core ;;
    full)
        core
        audit
        coverage
        bench
        ;;
    -h|--help|help)
        usage
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac
