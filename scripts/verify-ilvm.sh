#!/usr/bin/env bash
# Run ILVM formal specification verification, 100% spec mutation anti-vacuity,
# invariants ledger validation, and workspace-wide non-core PR seam diff gating.
#
# Usage:
#   scripts/verify-ilvm.sh [--base <git-ref>] [--specs-only] [--diff-only]
#
# Environment overrides:
#   ILVM_BIN                         Path to ilvm executable (auto-discovered if unset)
#   MABOX_ILVM_ALLOW_VERSION_MISMATCH  Set to 1 to bypass strict formal/ilvm/ILVM_VERSION check

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ILVM_DIR="$ROOT_DIR/formal/ilvm"
VERSION_FILE="$ILVM_DIR/ILVM_VERSION"

BASE_REF=""
SPECS_ONLY=0
DIFF_ONLY=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --base)
            if [[ $# -lt 2 ]]; then
                echo "verify-ilvm.sh: --base requires a git ref" >&2
                exit 2
            fi
            BASE_REF="$2"
            shift 2
            ;;
        --specs-only)
            SPECS_ONLY=1
            shift
            ;;
        --diff-only)
            DIFF_ONLY=1
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [--base <git-ref>] [--specs-only] [--diff-only]"
            exit 0
            ;;
        *)
            echo "verify-ilvm.sh: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ ! -f "$VERSION_FILE" ]]; then
    echo "error: missing pinned ILVM version file: $VERSION_FILE" >&2
    exit 1
fi
PINNED_TAG="$(tr -d '[:space:]' < "$VERSION_FILE")"
PINNED_SEMVER="${PINNED_TAG#v}"

ILVM_BIN="${ILVM_BIN:-}"
if [[ -z "$ILVM_BIN" ]]; then
    for candidate in \
        "$(command -v ilvm 2>/dev/null || true)" \
        "$HOME/.cache/mabox-ilvm/${PINNED_TAG}/bin/ilvm" \
        "$ROOT_DIR/target/tools/ilvm/ilvm" \
        "/Volumes/Media/cargo-target/shared/release/ilvm"; do
        if [[ -n "$candidate" && -x "$candidate" ]]; then
            ILVM_BIN="$candidate"
            break
        fi
    done
fi

if [[ -z "$ILVM_BIN" || ! -x "$ILVM_BIN" ]]; then
    echo "error: ilvm binary not found (set ILVM_BIN or install hrhrng/ilvm ${PINNED_TAG})" >&2
    exit 1
fi

ACTUAL_VERSION="$("$ILVM_BIN" --version 2>&1 | head -n 1)"
if [[ "${MABOX_ILVM_ALLOW_VERSION_MISMATCH:-0}" != "1" ]]; then
    if [[ "$ACTUAL_VERSION" != "ilvm ${PINNED_SEMVER}"* ]]; then
        echo "error: ILVM version mismatch: expected 'ilvm ${PINNED_SEMVER}' (from formal/ilvm/ILVM_VERSION), got '${ACTUAL_VERSION}'" >&2
        exit 1
    fi
fi

echo "=== Mabox ILVM Formal Verification Gate (${ACTUAL_VERSION}, binary=${ILVM_BIN}) ==="

cd "$ROOT_DIR"

if [[ "$DIFF_ONLY" -eq 0 ]]; then
    SPECS=()
    shopt -s nullglob
    for spec_path in "$ILVM_DIR"/*.ilvm; do
        SPECS+=("$spec_path")
    done
    shopt -u nullglob

    if [[ ${#SPECS[@]} -eq 0 ]]; then
        echo "error: no .ilvm specifications found in $ILVM_DIR" >&2
        exit 1
    fi

    echo "=== 1. Formal model check + 100% mutation anti-vacuity (${#SPECS[@]} specs) ==="
    passed=0
    failed=0
    for spec_path in "${SPECS[@]}"; do
        rel_spec="${spec_path#"$ROOT_DIR"/}"
        set +e
        check_json="$("$ILVM_BIN" check "$spec_path" --format json 2>&1)"
        check_rc=$?
        set -e
        if [[ $check_rc -ne 0 ]]; then
            echo "  FAIL [check] $rel_spec (exit $check_rc):" >&2
            printf '%s\n' "$check_json" | tail -n 20 >&2
            failed=$((failed + 1))
            continue
        fi

        if ! check_summary="$(printf '%s' "$check_json" | python3 -c '
import json, sys
d = json.load(sys.stdin)
status = d.get("status")
truncated = d.get("truncated")
clipped = d.get("u64_bound_clipped")
violation = d.get("violation")
liveness = d.get("liveness_violation")
if status != "OK" or truncated is not False or clipped is not False or violation is not None or liveness is not None:
    print(f"invalid check result: status={status} truncated={truncated} u64_bound_clipped={clipped} violation={violation} liveness={liveness}", file=sys.stderr)
    sys.exit(1)
states = d.get("states_explored", 0)
edges = d.get("edges_explored", 0)
print(f"states={states} edges={edges} truncated=false u64_bound_clipped=false")
')"; then
            echo "  FAIL [check-json] $rel_spec" >&2
            failed=$((failed + 1))
            continue
        fi

        set +e
        mut_out="$("$ILVM_BIN" check "$spec_path" --mutate 2>&1)"
        mut_rc=$?
        set -e
        if [[ $mut_rc -ne 0 ]]; then
            echo "  FAIL [mutate] $rel_spec (exit $mut_rc):" >&2
            printf '%s\n' "$mut_out" | tail -n 25 >&2
            failed=$((failed + 1))
            continue
        fi

        if ! mut_summary="$(printf '%s' "$mut_out" | python3 -c '
import re, sys
first = sys.stdin.readline().strip()
m = re.search(r"(\d+)/(\d+)\s+(?:non-equivalent\s+)?mutants killed\s+\((\d+)%", first)
if not m:
    print(f"could not parse mutation summary: {first}", file=sys.stderr)
    sys.exit(1)
killed, total, pct = int(m.group(1)), int(m.group(2)), int(m.group(3))
if total <= 0 or killed != total or pct != 100:
    print(f"non-100% mutant kill score: {killed}/{total} ({pct}%)", file=sys.stderr)
    sys.exit(1)
print(f"mutants={killed}/{total} (100%)")
')"; then
            echo "  FAIL [mutate-score] $rel_spec" >&2
            failed=$((failed + 1))
            continue
        fi

        echo "  PASS $rel_spec ($check_summary, $mut_summary)"
        passed=$((passed + 1))
    done

    echo "=== ILVM Specs Summary: $passed passed, $failed failed ==="
    if [[ $failed -ne 0 ]]; then
        exit 1
    fi

    echo "=== 2. Master Invariants Ledger Check (formal/invariants.md) ==="
    "$ILVM_BIN" check "$ROOT_DIR/formal/invariants.md" --root "$ROOT_DIR"
fi

if [[ "$SPECS_ONLY" -eq 0 ]]; then
    if [[ -z "$BASE_REF" ]]; then
        if [[ -n "${GITHUB_BASE_REF:-}" ]] && git rev-parse --verify "origin/${GITHUB_BASE_REF}^{commit}" >/dev/null 2>&1; then
            BASE_REF="origin/${GITHUB_BASE_REF}"
        elif git rev-parse --verify "origin/main^{commit}" >/dev/null 2>&1; then
            BASE_REF="origin/main"
        elif git rev-parse --verify "main^{commit}" >/dev/null 2>&1; then
            BASE_REF="main"
        elif git rev-parse --verify "HEAD~1^{commit}" >/dev/null 2>&1; then
            BASE_REF="HEAD~1"
        else
            echo "error: unable to resolve a git base ref for ilvm diff (pass --base <ref>)" >&2
            exit 1
        fi
    fi

    EFFECTIVE_BASE="$BASE_REF"
    if merge_base="$(git merge-base "$BASE_REF" HEAD 2>/dev/null)" && [[ -n "$merge_base" ]]; then
        EFFECTIVE_BASE="$merge_base"
    fi

    echo "=== 3. Non-Core PR Seam Diff Gate (base=${BASE_REF}, merge-base=${EFFECTIVE_BASE}) ==="
    OUT_FILE="$(mktemp "${TMPDIR:-/tmp}/mabox-ilvm-seam.XXXXXX")"
    trap 'rm -f "$OUT_FILE"' EXIT

    start_ms="$(python3 -c 'import time; print(int(time.time() * 1000))')"
    set +e
    "$ILVM_BIN" diff . --base "$EFFECTIVE_BASE" --format seam > "$OUT_FILE"
    diff_rc=$?
    set -e
    end_ms="$(python3 -c 'import time; print(int(time.time() * 1000))')"
    elapsed_ms=$((end_ms - start_ms))
    if [[ $elapsed_ms -lt 0 ]]; then
        elapsed_ms=0
    fi

    cat "$OUT_FILE"
    echo "=== ilvm diff completed in ${elapsed_ms} ms (exit ${diff_rc}) ==="

    if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
        {
            echo "## ILVM Formal PR Seam Gate (\`${BASE_REF}\`, ${elapsed_ms} ms)"
            echo ""
            cat "$OUT_FILE"
            echo ""
        } >> "$GITHUB_STEP_SUMMARY"
    fi

    if [[ $diff_rc -ne 0 ]]; then
        exit "$diff_rc"
    fi
fi
