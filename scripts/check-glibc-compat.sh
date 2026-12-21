#!/usr/bin/env bash
#
# Verify that one or more Linux ELF binaries require no glibc symbol version
# newer than MAX_GLIBC (e.g. 2.35 for Ubuntu 22.04 LTS compatibility).
#
# Usage:
#   scripts/check-glibc-compat.sh <max_glibc_version> <binary>...
#
# Example:
#   scripts/check-glibc-compat.sh 2.35 target/x86_64-unknown-linux-gnu/release/mabox

set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "usage: $0 <max_glibc_version> <binary>..." >&2
    exit 2
fi

MAX_GLIBC="$1"
shift

if ! [[ "$MAX_GLIBC" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; then
    echo "error: invalid max glibc version '${MAX_GLIBC}' (expected e.g. 2.35)" >&2
    exit 2
fi

extract_glibc_versions() {
    local bin="$1"
    if command -v readelf >/dev/null 2>&1; then
        readelf -V --wide "$bin" 2>/dev/null \
            | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' \
            | sed 's/^GLIBC_//' \
            | sort -uV || true
    elif command -v objdump >/dev/null 2>&1; then
        objdump -T "$bin" 2>/dev/null \
            | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' \
            | sed 's/^GLIBC_//' \
            | sort -uV || true
    else
        echo "error: neither readelf nor objdump is installed" >&2
        return 2
    fi
}

version_gt() {
    local a="$1" b="$2"
    [[ "$a" != "$b" ]] && [[ "$(printf '%s\n%s\n' "$b" "$a" | sort -V | tail -n1)" == "$a" ]]
}

FAILED=0

for bin in "$@"; do
    if [[ ! -f "$bin" ]]; then
        echo "FAIL: binary not found: ${bin}" >&2
        FAILED=1
        continue
    fi

    VERSIONS="$(extract_glibc_versions "$bin")"
    if [[ -z "$VERSIONS" ]]; then
        echo "OK: ${bin} (static / no GLIBC symbol versions)"
        continue
    fi

    HIGHEST="$(printf '%s\n' "$VERSIONS" | tail -n1)"
    OFFENDING=()
    while IFS= read -r ver; do
        [[ -n "$ver" ]] || continue
        if version_gt "$ver" "$MAX_GLIBC"; then
            OFFENDING+=("GLIBC_${ver}")
        fi
    done <<< "$VERSIONS"

    if (( ${#OFFENDING[@]} > 0 )); then
        echo "FAIL: ${bin} requires glibc > ${MAX_GLIBC} (max found: GLIBC_${HIGHEST}; offending: ${OFFENDING[*]})" >&2
        FAILED=1
    else
        echo "OK: ${bin} (max required: GLIBC_${HIGHEST} <= GLIBC_${MAX_GLIBC})"
    fi
done

exit "$FAILED"
