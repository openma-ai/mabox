#!/usr/bin/env bash
# Verify all Lean 4 unbounded mathematical proofs (`formal/lean/`), enforce
# zero `sorry` / zero custom `axiom` usage, run anti-vacuity negative checking,
# and execute Differential Random Testing (DRT) against the Rust pure policy core.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LEAN_DIR="$ROOT_DIR/formal/lean"

# Resolve lake / lean from PATH or local target/tools/lean4 install.
if ! command -v lake >/dev/null 2>&1; then
    if [[ -x "$ROOT_DIR/target/tools/lean4/bin/lake" ]]; then
        export PATH="$ROOT_DIR/target/tools/lean4/bin:$PATH"
    elif [[ -x "$HOME/.elan/bin/lake" ]]; then
        export PATH="$HOME/.elan/bin:$PATH"
    fi
fi

if ! command -v lake >/dev/null 2>&1 || ! command -v lean >/dev/null 2>&1; then
    echo "error: Lean 4 (lean/lake) not found on PATH, target/tools/lean4/bin, or ~/.elan/bin" >&2
    exit 1
fi

echo "=== 1. Static zero-sorry / zero-axiom audit ==="
if grep -rnE '^\s*(axiom\b|sorry\b)|\bsorry\b' "$LEAN_DIR/MaboxProofs.lean" "$LEAN_DIR/MaboxProofs/" ; then
    echo "error: forbidden 'sorry' or custom 'axiom' found in Lean 4 proofs!" >&2
    exit 1
fi
echo "  PASS: zero sorry / custom axiom tokens in formal/lean/MaboxProofs*"

echo "=== 2. Compile Lean 4 unbounded proofs & DRT oracle (lake build) ==="
cd "$LEAN_DIR"
set +e
build_out="$(lake build 2>&1)"
build_rc=$?
set -e
printf '%s\n' "$build_out"
if [[ $build_rc -ne 0 ]]; then
    exit "$build_rc"
fi

if printf '%s\n' "$build_out" | grep -q "sorryAx"; then
    echo "error: Lean kernel reported 'sorryAx' in #print axioms output!" >&2
    exit 1
fi
echo "  PASS: all Lean 4 unbounded proofs compiled with zero sorryAx"

echo "=== 3. Anti-vacuity negative proof check (NegativeCheck.lean MUST fail) ==="
set +e
lake env lean "$LEAN_DIR/NegativeCheck.lean" >/dev/null 2>&1
neg_rc=$?
set -e
if [[ $neg_rc -eq 0 ]]; then
    echo "error: NegativeCheck.lean unexpectedly succeeded! Anti-vacuity check failed." >&2
    exit 1
fi
echo "  PASS: NegativeCheck.lean rejected as expected (exit $neg_rc)"

ORACLE_BIN="$LEAN_DIR/.lake/build/bin/mabox-drt-oracle"
if [[ "$(uname -s)" == "Linux" ]] && [[ -x "$ORACLE_BIN" ]]; then
    ORACLE_RUNNER="$ORACLE_BIN"
else
    ORACLE_RUNNER="$ROOT_DIR/target/tools/run-lean-drt.sh"
    mkdir -p "$(dirname "$ORACLE_RUNNER")"
    cat >"$ORACLE_RUNNER" <<EOF
#!/usr/bin/env bash
set -euo pipefail
export PATH="$PATH"
cd "$LEAN_DIR"
exec lake env lean --run MaboxProofs/DrtRunner.lean
EOF
    chmod +x "$ORACLE_RUNNER"
fi

echo "=== 4. Rust <-> Lean 4 Differential Random Testing (DRT) ==="
cd "$ROOT_DIR"
if [[ -f "$ROOT_DIR/crates/mabox-verify/tests/lean4_drt.rs" ]]; then
    MABOX_LEAN_ORACLE_BIN="$ORACLE_RUNNER" \
        cargo test --locked -p mabox-verify --test lean4_drt -- --nocapture
else
    echo "  (mabox-verify lean4_drt test not present yet; running direct oracle smoke test)"
    smoke_out="$(printf 'AUTH|1|tenant|acme|read|evil\nISO|isolate|-|auto_upgrade||container,micro_vm|\nEGRESS|0|link_local_or_metadata|1|1|0|1\nDAG|1:none,2:1,3:2|3|1\n' | "$ORACLE_RUNNER")"
    printf '%s\n' "$smoke_out"
    printf '%s\n' "$smoke_out" | grep -Fxq 'DENY:cross_tenant_forbidden'
    printf '%s\n' "$smoke_out" | grep -Fxq 'SOME:micro_vm'
    printf '%s\n' "$smoke_out" | grep -Fxq 'deny_ssrf'
    printf '%s\n' "$smoke_out" | grep -Fxq 'DAG:1:0'
    echo "  PASS: Lean 4 DRT oracle smoke verified"
fi
