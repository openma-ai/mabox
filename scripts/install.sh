#!/bin/sh
set -eu

# Install prebuilt `mabox` binaries from GitHub Releases with strict SHA-256
# verification.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/openma-ai/mabox/main/scripts/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/openma-ai/mabox/main/scripts/install.sh | sh -s -- --with-server
#   curl -fsSL https://raw.githubusercontent.com/openma-ai/mabox/main/scripts/install.sh | MABOX_VERSION=v0.1.0 MABOX_COMPONENTS=cli,node,control MABOX_INSTALL_DIR=/usr/local/bin sh

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]

Install prebuilt `mabox` CLI and optional Linux server binaries from GitHub
Releases with strict SHA-256 verification.

Options:
  --with-server        Install cli, control (`mabox-control-server`), and node (`mabox-node-agent`)
  --components LIST    Comma-separated components: cli, control, node, server, all (default: cli)
  --version TAG        Release tag to install (overrides MABOX_VERSION)
  --install-dir DIR    Destination directory (overrides MABOX_INSTALL_DIR)
  -h, --help           Show this help message

Environment variables:
  MABOX_VERSION      Release tag to install (default: latest GitHub Release, e.g. v0.1.0; use `nightly` for main)
  MABOX_COMPONENTS   Comma-separated components to install (default: cli)
  MABOX_INSTALL_DIR  Destination directory (default: ~/.local/bin)
  MABOX_REPO         GitHub repository in owner/name form (default: openma-ai/mabox)
EOF
}

REPO="${MABOX_REPO:-openma-ai/mabox}"
INSTALL_DIR="${MABOX_INSTALL_DIR:-${HOME}/.local/bin}"
VERSION="${MABOX_VERSION:-}"
COMPONENTS="${MABOX_COMPONENTS:-cli}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h | --help)
      usage
      exit 0
      ;;
    --with-server)
      COMPONENTS="cli,control,node"
      shift
      ;;
    --components)
      if [ "$#" -lt 2 ]; then
        echo "error: --components requires a value (e.g. cli,control,node)" >&2
        exit 1
      fi
      COMPONENTS="$2"
      shift 2
      ;;
    --components=*)
      COMPONENTS="${1#*=}"
      shift
      ;;
    --version)
      if [ "$#" -lt 2 ]; then
        echo "error: --version requires a release tag" >&2
        exit 1
      fi
      VERSION="$2"
      shift 2
      ;;
    --version=*)
      VERSION="${1#*=}"
      shift
      ;;
    --install-dir)
      if [ "$#" -lt 2 ]; then
        echo "error: --install-dir requires a directory path" >&2
        exit 1
      fi
      INSTALL_DIR="$2"
      shift 2
      ;;
    --install-dir=*)
      INSTALL_DIR="${1#*=}"
      shift
      ;;
    *)
      echo "error: unknown argument '$1' (run with --help for usage)" >&2
      exit 1
      ;;
  esac
done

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

WANT_CLI=0
WANT_CONTROL=0
WANT_NODE=0

parse_components() {
  raw="$1"
  old_ifs="$IFS"
  IFS=','
  # Intentional word splitting on comma-delimited component list.
  # shellcheck disable=SC2086
  set -- $raw
  IFS="$old_ifs"
  if [ "$#" -eq 0 ]; then
    echo "error: empty component list (expected subset of cli,control,node,server,all)" >&2
    exit 1
  fi
  for item in "$@"; do
    comp="$(printf '%s' "$item" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
    case "$comp" in
      "")
        continue
        ;;
      cli)
        WANT_CLI=1
        ;;
      control | control-server)
        WANT_CONTROL=1
        ;;
      node | node-agent)
        WANT_NODE=1
        ;;
      server)
        WANT_CONTROL=1
        WANT_NODE=1
        ;;
      all)
        WANT_CLI=1
        WANT_CONTROL=1
        WANT_NODE=1
        ;;
      *)
        echo "error: unknown component '${comp}' (supported: cli, control, node, server, all)" >&2
        exit 1
        ;;
    esac
  done
  if [ "$WANT_CLI" -eq 0 ] && [ "$WANT_CONTROL" -eq 0 ] && [ "$WANT_NODE" -eq 0 ]; then
    echo "error: no valid components selected (supported: cli, control, node, server, all)" >&2
    exit 1
  fi
}

parse_components "$COMPONENTS"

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
if [ "$WANT_CONTROL" -eq 1 ] || [ "$WANT_NODE" -eq 1 ]; then
  case "$TARGET" in
    *-unknown-linux-gnu) ;;
    *)
      echo "error: prebuilt mabox-control-server and mabox-node-agent binaries are only published for Linux (x86_64/aarch64), not ${TARGET}" >&2
      exit 1
      ;;
  esac
fi

if [ -z "$VERSION" ]; then
  VERSION="$(resolve_latest_version)"
fi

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

install_binary() {
  src_path="$1"
  bin_name="$2"
  if [ ! -f "$src_path" ]; then
    echo "error: release archive did not contain '${bin_name}' binary" >&2
    exit 1
  fi
  mkdir -p "$INSTALL_DIR"
  STAGE_BIN="${INSTALL_DIR}/.${bin_name}.tmp.$$"
  cp "$src_path" "$STAGE_BIN"
  chmod 0755 "$STAGE_BIN"
  mv -f "$STAGE_BIN" "${INSTALL_DIR}/${bin_name}"
  STAGE_BIN=""
  echo "Installed ${bin_name} ${VERSION} to ${INSTALL_DIR}/${bin_name}"
}

download_and_extract() {
  archive="$1"
  extract_dir="$2"
  echo "Downloading ${archive} from ${REPO} (${VERSION})..."
  curl -fsSL "${BASE_URL}/${archive}" -o "${TMP_DIR}/${archive}"
  curl -fsSL "${BASE_URL}/${archive}.sha256" -o "${TMP_DIR}/${archive}.sha256"
  verify_sha256 "${TMP_DIR}/${archive}" "${TMP_DIR}/${archive}.sha256"
  mkdir -p "$extract_dir"
  tar -xzf "${TMP_DIR}/${archive}" -C "$extract_dir"
}

if [ "$WANT_CLI" -eq 1 ]; then
  CLI_ARCHIVE="mabox-${VERSION}-${TARGET}.tar.gz"
  download_and_extract "$CLI_ARCHIVE" "${TMP_DIR}/cli"
  install_binary "${TMP_DIR}/cli/mabox" "mabox"
fi

if [ "$WANT_CONTROL" -eq 1 ] || [ "$WANT_NODE" -eq 1 ]; then
  SERVER_ARCHIVE="mabox-server-${VERSION}-${TARGET}.tar.gz"
  download_and_extract "$SERVER_ARCHIVE" "${TMP_DIR}/server"
  if [ "$WANT_CONTROL" -eq 1 ]; then
    install_binary "${TMP_DIR}/server/mabox-control-server" "mabox-control-server"
  fi
  if [ "$WANT_NODE" -eq 1 ]; then
    install_binary "${TMP_DIR}/server/mabox-node-agent" "mabox-node-agent"
  fi
fi

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Note: add ${INSTALL_DIR} to your PATH, e.g.:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
if [ "$WANT_CONTROL" -eq 1 ] || [ "$WANT_NODE" -eq 1 ]; then
  echo "Next steps: start \`mabox-control-server\` and \`mabox-node-agent\` (or run \`mabox doctor\`)."
else
  echo "Next steps: run \`mabox doctor\`, then \`mabox dev\` to start the local server."
fi
