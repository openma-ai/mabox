#!/usr/bin/env bash
#
# Fetch prebuilt Mabox production server binaries and guest VM assets
# (firecracker, vmlinux, dev-rootfs.ext4, mabox-guest-agent) onto a Linux
# host in ~15 seconds instead of compiling on bare metal.
#
# Sources (pick one):
#   MABOX_RELEASE_TAG=<tag>   Download from GitHub Release (works unauthenticated on public repo)
#   MABOX_GH_RUN_ID=<id>      Download from a GitHub Actions workflow run via `gh run download`
#
# Optional env vars:
#   MABOX_GH_REPO             GitHub repo slug (default: openma-ai/mabox)
#   MABOX_BIN_DIR             Destination for server/worker binaries (default: /opt/mabox/bin)
#   MABOX_ARTIFACT_SRC_DIR    Destination for guest VM assets (default: /opt/mabox/artifacts)
#   MABOX_SKIP_GUEST_ASSETS   Set true to fetch only server binaries (default: false)

set -euo pipefail

MABOX_GH_REPO="${MABOX_GH_REPO:-openma-ai/mabox}"
MABOX_RELEASE_TAG="${MABOX_RELEASE_TAG:-}"
MABOX_GH_RUN_ID="${MABOX_GH_RUN_ID:-}"
MABOX_BIN_DIR="${MABOX_BIN_DIR:-/opt/mabox/bin}"
MABOX_ARTIFACT_SRC_DIR="${MABOX_ARTIFACT_SRC_DIR:-/opt/mabox/artifacts}"
MABOX_SKIP_GUEST_ASSETS="${MABOX_SKIP_GUEST_ASSETS:-false}"

log() {
    printf '[%s] [mabox-fetch-artifacts] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

die() {
    printf '[%s] [mabox-fetch-artifacts] ERROR: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
    exit 1
}

if [[ -z "$MABOX_RELEASE_TAG" && -z "$MABOX_GH_RUN_ID" ]]; then
    die "set either MABOX_RELEASE_TAG (e.g. nightly or v0.1.0) or MABOX_GH_RUN_ID"
fi

case "$(uname -m)" in
    x86_64|amd64) ARCH="x86_64" ;;
    aarch64|arm64) ARCH="aarch64" ;;
    *) die "unsupported arch: $(uname -m)" ;;
esac

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mabox-prebuilt.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

BINS_TAR="mabox-prod-bins-linux-${ARCH}.tar.gz"
GUEST_TAR="mabox-prod-guest-assets-linux-${ARCH}.tar.zst"

if [[ -n "$MABOX_RELEASE_TAG" ]]; then
    BASE_URL="https://github.com/${MABOX_GH_REPO}/releases/download/${MABOX_RELEASE_TAG}"
    log "Downloading ${BINS_TAR} from release ${MABOX_RELEASE_TAG}..."
    curl -fsSL "${BASE_URL}/${BINS_TAR}" -o "${TMP_DIR}/${BINS_TAR}"
    curl -fsSL "${BASE_URL}/${BINS_TAR}.sha256" -o "${TMP_DIR}/${BINS_TAR}.sha256"
    (cd "$TMP_DIR" && sha256sum -c "${BINS_TAR}.sha256")

    if [[ "$MABOX_SKIP_GUEST_ASSETS" != "true" ]]; then
        log "Downloading ${GUEST_TAR} from release ${MABOX_RELEASE_TAG}..."
        curl -fsSL "${BASE_URL}/${GUEST_TAR}" -o "${TMP_DIR}/${GUEST_TAR}"
        curl -fsSL "${BASE_URL}/${GUEST_TAR}.sha256" -o "${TMP_DIR}/${GUEST_TAR}.sha256"
        (cd "$TMP_DIR" && sha256sum -c "${GUEST_TAR}.sha256")
    fi
else
    command -v gh >/dev/null 2>&1 || die "gh CLI is required when using MABOX_GH_RUN_ID"
    log "Downloading artifacts from workflow run ${MABOX_GH_RUN_ID}..."
    gh run download "$MABOX_GH_RUN_ID" --repo "$MABOX_GH_REPO" \
        -n "mabox-prod-bins-linux-${ARCH}" -D "$TMP_DIR"
    (cd "$TMP_DIR" && sha256sum -c "${BINS_TAR}.sha256")
    if [[ "$MABOX_SKIP_GUEST_ASSETS" != "true" ]]; then
        gh run download "$MABOX_GH_RUN_ID" --repo "$MABOX_GH_REPO" \
            -n "mabox-prod-guest-assets-linux-${ARCH}" -D "$TMP_DIR"
        (cd "$TMP_DIR" && sha256sum -c "${GUEST_TAR}.sha256")
    fi
fi

install -d -m 0755 "$MABOX_BIN_DIR" "$MABOX_ARTIFACT_SRC_DIR"
tar -xzf "${TMP_DIR}/${BINS_TAR}" -C "$MABOX_BIN_DIR"
chmod 0755 "${MABOX_BIN_DIR}"/mabox-*
if [[ -f "${MABOX_BIN_DIR}/mabox-guest-agent" ]]; then
    install -m 0755 "${MABOX_BIN_DIR}/mabox-guest-agent" "${MABOX_ARTIFACT_SRC_DIR}/mabox-guest-agent"
fi

if [[ "$MABOX_SKIP_GUEST_ASSETS" != "true" && -f "${TMP_DIR}/${GUEST_TAR}" ]]; then
    command -v zstd >/dev/null 2>&1 || die "zstd is required to extract ${GUEST_TAR}"
    log "Extracting sparse guest VM assets into ${MABOX_ARTIFACT_SRC_DIR}..."
    tar --sparse -I zstd -xf "${TMP_DIR}/${GUEST_TAR}" -C "$MABOX_ARTIFACT_SRC_DIR"
    chmod 0755 "${MABOX_ARTIFACT_SRC_DIR}/firecracker" "${MABOX_ARTIFACT_SRC_DIR}/mabox-guest-agent"
fi

log "Prebuilt artifacts ready:"
ls -lh "$MABOX_BIN_DIR" "$MABOX_ARTIFACT_SRC_DIR"
