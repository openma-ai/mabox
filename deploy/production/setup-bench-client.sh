#!/usr/bin/env bash
#
# Turnkey bootstrap for an EXTERNAL US PUBLIC-INTERNET benchmark driver host
# (e.g. a small AWS us-east-2 / separate-VPC us-east-1 VM, Vultr EWR VM, or
# GitHub Actions ubuntu-24.04 US runner).
#
# Why a US public cloud runner (NEVER a residential/overseas laptop):
#   - ComputeSDK runs daily benchmarks from Namespace US-East (Ashburn, VA)
#     and AWS us-west-2 (Oregon) runners over public HTTPS.
#   - StarSling HPC runs from GitHub Actions ubuntu-24.04 (Azure US) runners.
#   - Running from a trans-Pacific residential laptop injects +180-350 ms RTT
#     into every HTTP call and invalidates TTI / Pause-Resume / Fan-Out scores.
#
# What this script installs and verifies:
#   1. Node.js 24, pnpm, git, python3, jq, curl, dnsutils.
#   2. Clones unmodified upstream `computesdk/benchmarks` (or updates it),
#      installs dependencies, and injects `computesdk_mabox_provider.ts`.
#   3. Verifies public DNS resolution (rejects RFC1918/loopback) and measures
#      real public HTTPS RTT to MABOX_PUBLIC_URL/readyz (warns/fails if >80ms).
#
# Optional env vars:
#   MABOX_REPO_DIR       Path to mabox checkout (default: current repo root)
#   COMPUTESDK_DIR       Where to clone computesdk/benchmarks (default: /opt/computesdk-benchmarks)
#   MABOX_PUBLIC_URL     Optional public HTTPS URL to preflight (e.g. https://bench.mabox.dev)
#   MABOX_TLS_CA_FILE    Optional CA bundle for IP-TLS mode
#   MAX_PUBLIC_RTT_MS    Max acceptable median HTTPS RTT in ms (default: 80)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MABOX_REPO_DIR="${MABOX_REPO_DIR:-$(cd "${SCRIPT_DIR}/../.." && pwd)}"
COMPUTESDK_DIR="${COMPUTESDK_DIR:-/opt/computesdk-benchmarks}"
MABOX_PUBLIC_URL="${MABOX_PUBLIC_URL:-}"
MABOX_TLS_CA_FILE="${MABOX_TLS_CA_FILE:-}"
MAX_PUBLIC_RTT_MS="${MAX_PUBLIC_RTT_MS:-80}"

log() {
    printf '[%s] [mabox-bench-client] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

die() {
    printf '[%s] [mabox-bench-client] ERROR: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
    exit 1
}

install_toolchains() {
    if command -v apt-get >/dev/null 2>&1 && [[ "$(id -u)" -eq 0 ]]; then
        log "Installing Node.js 24, pnpm, python3, git, curl, jq..."
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends \
            ca-certificates curl git jq python3 python3-pip gnupg dnsutils
        if ! command -v node >/dev/null 2>&1 || [[ "$(node -v | sed 's/^v//' | cut -d. -f1)" -lt 22 ]]; then
            curl -fsSL https://deb.nodesource.com/setup_24.x | bash -
            apt-get install -y -qq nodejs
        fi
        if ! command -v pnpm >/dev/null 2>&1; then
            npm install -g pnpm@10
        fi
    fi

    for cmd in node pnpm python3 git curl; do
        command -v "$cmd" >/dev/null 2>&1 || die "missing required tool: ${cmd}"
    done
    log "Verified toolchains: node=$(node -v), pnpm=$(pnpm -v), python3=$(python3 --version | awk '{print $2}')"
}

prepare_computesdk_repo() {
    local provider_src="${MABOX_REPO_DIR}/benchmarks/harness/computesdk_mabox_provider.ts"
    [[ -f "$provider_src" ]] || die "missing ${provider_src}"

    if [[ -d "${COMPUTESDK_DIR}/.git" ]]; then
        log "Updating existing computesdk/benchmarks checkout in ${COMPUTESDK_DIR}..."
        git -C "$COMPUTESDK_DIR" fetch --depth 1 origin master
        git -C "$COMPUTESDK_DIR" reset --hard origin/master
    else
        log "Cloning unmodified upstream computesdk/benchmarks into ${COMPUTESDK_DIR}..."
        mkdir -p "$(dirname "$COMPUTESDK_DIR")"
        git clone --depth 1 https://github.com/computesdk/benchmarks.git "$COMPUTESDK_DIR"
    fi

    log "Installing computesdk/benchmarks dependencies and building @benchsdk/runner..."
    (
        cd "$COMPUTESDK_DIR"
        pnpm install --frozen-lockfile || pnpm install
        pnpm --filter @benchsdk/runner build 2>/dev/null || pnpm build 2>/dev/null || true
    )

    mkdir -p "${COMPUTESDK_DIR}/benchmarks/sandbox/custom"
    cp -f "$provider_src" "${COMPUTESDK_DIR}/benchmarks/sandbox/custom/mabox_provider.ts"

    # Idempotently register the `mabox` provider in upstream ComputeSDK provider registries
    python3 - "$COMPUTESDK_DIR" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])
targets = [
    (root / "benchmarks/sandbox/providers.ts", "./custom/mabox_provider.js"),
    (root / "benchmarks/stealth/sandbox/providers.ts", "../../sandbox/custom/mabox_provider.js"),
]
entry = (
    "  {\n"
    "    name: 'mabox',\n"
    "    requiredEnvVars: ['MABOX_CONTROL_URL', 'MABOX_CONTROL_API_TOKEN'],\n"
    "    createCompute: () => mabox(),\n"
    "  },\n"
)
for fp, imp in targets:
    if not fp.is_file():
        continue
    text = fp.read_text(encoding="utf-8")
    if "name: 'mabox'" in text or 'name: "mabox"' in text:
        continue
    idx = text.rfind("];")
    if idx == -1:
        raise SystemExit(f"Could not find closing ]; in {fp}")
    fp.write_text(f"import {{ mabox }} from '{imp}';\n" + text[:idx] + entry + text[idx:], encoding="utf-8")
PY
    log "Staged and registered Mabox provider adapter in ${COMPUTESDK_DIR}"
}

preflight_public_vantage() {
    [[ -n "$MABOX_PUBLIC_URL" ]] || return 0
    log "Running external public-internet vantage preflight against ${MABOX_PUBLIC_URL}..."
    python3 - "$MABOX_PUBLIC_URL" "$MABOX_TLS_CA_FILE" "$MAX_PUBLIC_RTT_MS" <<'PY'
import ipaddress, socket, ssl, statistics, sys, time, urllib.parse, urllib.request

url = sys.argv[1].rstrip("/")
ca_file = sys.argv[2] or None
max_rtt_ms = float(sys.argv[3])

parsed = urllib.parse.urlparse(url)
if parsed.scheme != "https" or not parsed.hostname:
    raise SystemExit(f"ERROR: MABOX_PUBLIC_URL must use https:// (got {url})")

addrs = {info[4][0] for info in socket.getaddrinfo(parsed.hostname, parsed.port or 443, type=socket.SOCK_STREAM)}
for addr in addrs:
    ip = ipaddress.ip_address(addr)
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
        raise SystemExit(
            f"ERROR: {parsed.hostname} resolved to non-public address {addr}; "
            "external public-internet benchmarks require a public DNS/IP front-door"
        )

ctx = ssl.create_default_context(cafile=ca_file)
samples = []
for _ in range(5):
    t0 = time.perf_counter()
    with urllib.request.urlopen(f"{url}/readyz", timeout=10, context=ctx) as resp:
        resp.read()
        if resp.status != 200:
            raise SystemExit(f"ERROR: /readyz returned HTTP {resp.status}")
    samples.append((time.perf_counter() - t0) * 1000.0)

med = statistics.median(samples)
print(f"Public vantage OK: resolved={sorted(addrs)} median_https_rtt_ms={med:.2f} samples={[round(x, 2) for x in samples]}")
if med > max_rtt_ms:
    raise SystemExit(
        f"ERROR: median public HTTPS RTT {med:.2f}ms exceeds MAX_PUBLIC_RTT_MS={max_rtt_ms}ms. "
        "Do NOT benchmark from an overseas/residential laptop — run from a US East/Central public cloud VM "
        "(matching ComputeSDK Ashburn VA / StarSling Azure US runners)."
    )
PY
}

install_toolchains
prepare_computesdk_repo
preflight_public_vantage
log "External US public benchmark client ready. Run benchmarks/harness/run_all_ecosystems.py next."
