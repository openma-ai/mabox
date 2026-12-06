#!/usr/bin/env bash
# Run Leslie Lamport's TLA+ SANY parser and TLC model checker over all formal models.
#
# Usage:
#   scripts/verify-tla.sh                   # Verify all discovered fixed specs (expect 0 violations)
#   scripts/verify-tla.sh --reproduce-bugs  # Verify all discovered pre-fix specs produce counterexamples
#
# Environment overrides:
#   JAVA_BIN       Path to java executable (default: java on PATH)
#   TLA2TOOLS_JAR  Path to tla2tools.jar (default: searches common locations)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TLA_DIR="$ROOT_DIR/formal/tla"
MODE="fixed"

if [[ "${1:-}" == "--reproduce-bugs" ]]; then
    MODE="buggy"
elif [[ -n "${1:-}" ]]; then
    echo "Usage: $0 [--reproduce-bugs]" >&2
    exit 2
fi

JAVA_BIN="${JAVA_BIN:-}"
if [[ -z "$JAVA_BIN" ]]; then
    for candidate in \
        "$(command -v java 2>/dev/null || true)" \
        "$ROOT_DIR/target/tools/jre/Contents/Home/bin/java" \
        "$ROOT_DIR/target/tools/jre/bin/java"; do
        if [[ -n "$candidate" && -x "$candidate" ]] && "$candidate" -version >/dev/null 2>&1; then
            JAVA_BIN="$candidate"
            break
        fi
    done
fi
if [[ -z "$JAVA_BIN" ]] || ! "$JAVA_BIN" -version >/dev/null 2>&1; then
    echo "error: java runtime not found (set JAVA_BIN or install OpenJDK 21+)" >&2
    exit 1
fi

TLA2TOOLS_JAR="${TLA2TOOLS_JAR:-}"
if [[ -z "$TLA2TOOLS_JAR" ]]; then
    for candidate in \
        "$ROOT_DIR/target/tla/tla2tools.jar" \
        "$HOME/.local/share/tlaplus/tla2tools.jar" \
        "/usr/local/share/tlaplus/tla2tools.jar" \
        "/opt/homebrew/share/tlaplus/tla2tools.jar"; do
        if [[ -f "$candidate" ]]; then
            TLA2TOOLS_JAR="$candidate"
            break
        fi
    done
fi

if [[ -z "$TLA2TOOLS_JAR" || ! -f "$TLA2TOOLS_JAR" ]]; then
    echo "error: tla2tools.jar not found (set TLA2TOOLS_JAR=/path/to/tla2tools.jar)" >&2
    exit 1
fi

# Auto-discover every formal/tla/*.tla specification so newly added models are
# never silently omitted from CI.
MODELS=()
shopt -s nullglob
for tla_path in "$TLA_DIR"/*.tla; do
    MODELS+=("$(basename "$tla_path" .tla)")
done
shopt -u nullglob

if [[ ${#MODELS[@]} -eq 0 ]]; then
    echo "error: no .tla specifications found in $TLA_DIR" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mabox-tlc.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

cd "$TLA_DIR"

echo "=== Mabox TLA+ Formal Verification ($MODE mode, ${#MODELS[@]} models) ==="
passed=0
failed=0

for model in "${MODELS[@]}"; do
    tla_file="$model.tla"
    if [[ "$MODE" == "fixed" ]]; then
        cfg_file="$model.cfg"
    else
        cfg_file="bugs/${model}_Buggy.cfg"
    fi

    echo "--- [$model] ($cfg_file) ---"
    "$JAVA_BIN" -cp "$TLA2TOOLS_JAR" tla2sany.SANY "$tla_file" >/dev/null

    set +e
    out="$("$JAVA_BIN" -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC \
        -workers auto \
        -cleanup \
        -metadir "$WORK_DIR/$model" \
        -config "$cfg_file" \
        "$tla_file" 2>&1)"
    rc=$?
    set -e

    if [[ "$MODE" == "fixed" ]]; then
        if [[ $rc -eq 0 ]]; then
            summary="$(printf '%s\n' "$out" | grep -E 'states generated|Model checking completed' | tr '\n' ' ')"
            echo "  PASS: $summary"
            passed=$((passed + 1))
        else
            echo "  FAIL (exit $rc):"
            printf '%s\n' "$out" | tail -n 40
            failed=$((failed + 1))
        fi
    else
        if [[ $rc -ne 0 ]]; then
            violation="$(printf '%s\n' "$out" | grep -E 'Error: Invariant|Error: Temporal properties|Error: Action property|Error: Deadlock' | head -n 3 | tr '\n' ' ')"
            echo "  COUNTEREXAMPLE REPRODUCED (exit $rc): $violation"
            passed=$((passed + 1))
        else
            echo "  UNEXPECTED PASS: expected buggy model to violate an invariant!"
            failed=$((failed + 1))
        fi
    fi
done

echo "=== Summary ($MODE): $passed passed, $failed failed ==="
if [[ $failed -ne 0 ]]; then
    exit 1
fi
