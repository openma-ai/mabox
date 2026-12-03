#!/bin/sh
set -eu

# Install the prebuilt `mabox` CLI binary from GitHub Releases with strict
# SHA-256 verification.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/openma-ai/mabox/main/scripts/install.sh | sh
#   MABOX_VERSION=v0.1.0 MABOX_INSTALL_DIR=/usr/local/bin sh scripts/install.sh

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
      echo "error: unsupported platform ${os}/${arch}; install from source via \`cargo install --path crates/mabox-cli\`" >&2
      exit 1
      ;;
  esac
}

resolve_latest_version() {
  latest_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
  tag="${latest_url##*/}"
  if [ -z "$tag" ] || [ "$tag" = "releases" ] || [ "$tag" = "latest" ]; then
    echo "error: could not resolve latest release tag for ${REPO}; set MABOX_VERSION=vX.Y.Z or build from source" >&2
    exit 1
  fi
  printf '%s\n' "$tag"
}

verify_sha256() {
  archive_path="$1"
  checksum_file="$2"
  expected="$(awk '{print $1}' "$checksum_file")"
  if [ -z "$expected" ]; then
    echo "error: empty checksum file ${checksum_file}" >&2
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$archive_path" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$archive_path" | awk '{print $1}')"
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
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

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
chmod 0755 "${TMP_DIR}/mabox"
mv -f "${TMP_DIR}/mabox" "${INSTALL_DIR}/mabox"

echo "Installed mabox ${VERSION} to ${INSTALL_DIR}/mabox"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Note: add ${INSTALL_DIR} to your PATH, e.g.:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
echo "Next steps: run \`mabox doctor\` or \`mabox wt init --prepare-base\` inside a Git repo."
