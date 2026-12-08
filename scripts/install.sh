#!/bin/sh
set -eu

# Install the prebuilt `mabox` CLI binary from GitHub Releases with strict
# SHA-256 verification.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/openma-ai/mabox/main/scripts/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/openma-ai/mabox/main/scripts/install.sh | MABOX_VERSION=v0.1.0 MABOX_INSTALL_DIR=/usr/local/bin sh

usage() {
  cat <<'EOF'
Usage: install.sh [--help]

Install the prebuilt `mabox` CLI binary from GitHub Releases with SHA-256 verification.

Environment variables:
  MABOX_VERSION      Release tag to install (default: latest GitHub Release, e.g. v0.1.0)
  MABOX_INSTALL_DIR  Destination directory (default: ~/.local/bin)
  MABOX_REPO         GitHub repository in owner/name form (default: openma-ai/mabox)
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument '$1' (run with --help for usage)" >&2
      exit 1
      ;;
  esac
done

REPO="${MABOX_REPO:-openma-ai/mabox}"
INSTALL_DIR="${MABOX_INSTALL_DIR:-${HOME}/.local/bin}"
VERSION="${MABOX_VERSION:-}"

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required command '$1' was not found in PATH" >&2
    exit 1
  fi
}

need_cmd curl
need_cmd tar
need_cmd awk
need_cmd mktemp
need_cmd tr

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "${os}:${arch}" in
    Darwin:arm64 | Darwin:aarch64)
      printf '%s\n' "aarch64-apple-darwin"
      ;;
    Linux:x86_64 | Linux:amd64)
      printf '%s\n' "x86_64-unknown-linux-gnu"
      ;;
    Linux:aarch64 | Linux:arm64)
      printf '%s\n' "aarch64-unknown-linux-gnu"
      ;;
    *)
      echo "error: unsupported platform ${os}/${arch}; install from source via \`cargo install --path crates/mabox-cli --locked\`" >&2
      exit 1
      ;;
  esac
}

resolve_latest_version() {
  latest_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
  latest_url="${latest_url%/}"
  tag="${latest_url##*/}"
  tag="${tag%%\?*}"
  tag="${tag%%\#*}"
  if [ -z "$tag" ] || [ "$tag" = "releases" ] || [ "$tag" = "latest" ]; then
    echo "error: could not resolve latest release tag for ${REPO}; set MABOX_VERSION=vX.Y.Z or build from source (\`cargo install --path crates/mabox-cli --locked\`)" >&2
    exit 1
  fi
  printf '%s\n' "$tag"
}

verify_sha256() {
  archive_path="$1"
  checksum_file="$2"
  expected="$(awk 'NR == 1 {print $1}' "$checksum_file" | tr '[:upper:]' '[:lower:]' | tr -d '\r')"
  if [ -z "$expected" ]; then
    echo "error: empty checksum file ${checksum_file}" >&2
    exit 1
  fi
  case "$expected" in
    *[!0-9a-f]*)
      echo "error: invalid SHA-256 digest in ${checksum_file}" >&2
      exit 1
      ;;
  esac
  if [ "${#expected}" -ne 64 ]; then
    echo "error: invalid SHA-256 digest length in ${checksum_file}" >&2
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$archive_path" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$archive_path" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
  else
    echo "error: neither sha256sum nor shasum is available to verify checksum" >&2
    exit 1
  fi
  if [ "$expected" != "$actual" ]; then
    echo "error: SHA-256 mismatch for ${archive_path} (expected ${expected}, got ${actual})" >&2
    exit 1
  fi
}

TARGET="$(detect_target)"
if [ -z "$VERSION" ]; then
  VERSION="$(resolve_latest_version)"
fi

ARCHIVE="mabox-${VERSION}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

TMP_DIR="$(mktemp -d)"
STAGE_BIN=""
cleanup() {
  rm -rf "$TMP_DIR"
  if [ -n "$STAGE_BIN" ] && [ -e "$STAGE_BIN" ]; then
    rm -f "$STAGE_BIN"
  fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

echo "Downloading ${ARCHIVE} from ${REPO} (${VERSION})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/${ARCHIVE}.sha256" -o "${TMP_DIR}/${ARCHIVE}.sha256"
verify_sha256 "${TMP_DIR}/${ARCHIVE}" "${TMP_DIR}/${ARCHIVE}.sha256"

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
if [ ! -f "${TMP_DIR}/mabox" ]; then
  echo "error: release archive did not contain 'mabox' binary" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
STAGE_BIN="${INSTALL_DIR}/.mabox.tmp.$$"
cp "${TMP_DIR}/mabox" "$STAGE_BIN"
chmod 0755 "$STAGE_BIN"
mv -f "$STAGE_BIN" "${INSTALL_DIR}/mabox"
STAGE_BIN=""

echo "Installed mabox ${VERSION} to ${INSTALL_DIR}/mabox"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Note: add ${INSTALL_DIR} to your PATH, e.g.:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
echo "Next steps: run \`mabox doctor\`, then \`mabox dev\` to start the local server."
