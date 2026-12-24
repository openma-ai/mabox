#!/usr/bin/env bash
# ==============================================================================
# Self-Bootstrapped Control-Plane HA PostgreSQL Host Bootstrap Script (#90)
# ==============================================================================
# Strictly acyclic deployment BELOW `mabox-control`:
#   Layer 1 (`--role dcs`):          mabox-dcs (SlateDB on OSS)
#   Layer 2 (`--role pg`):           Patroni + PG 17 (failsafe + Watchdog + WAL-G)
#   Layer 2 (`--role wal-receiver`): Optional 3rd-AZ `pg_receivewal --synchronous`
#
# Use `--render-only --output-dir <dir>` to render and validate configs without
# requiring root privileges or systemd (CI & dry-run friendly).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROLE="${MABOX_PG_BOOTSTRAP_ROLE:-pg}"
RENDER_ONLY=false
INSTALL_WALG=false
WALG_VERSION="${WALG_VERSION:-v3.0.10}"
OUTPUT_DIR="/etc/mabox"

usage() {
    cat <<'EOF'
Usage: deploy/postgres/bootstrap-control-pg.sh [OPTIONS]

Options:
  --role <dcs|pg|wal-receiver>  Standalone host component to bootstrap (default: pg)
  --render-only                 Render configs & env files without installing systemd units
  --install-walg                Install `wal-g` (pinned release) & `daemontools` (`envdir`) if absent
  --output-dir <DIR>            Target configuration directory (default: /etc/mabox)
  -h, --help                    Show this help text

Environment variables for --role pg:
  PATRONI_SCOPE                 Patroni cluster name (default: mabox-control-pg)
  PATRONI_NAME                  Unique node name (e.g. pg-az-a)
  MABOX_AVAILABILITY_ZONE       Cloud availability zone (e.g. us-east-1a)
  MABOX_DCS_ENDPOINTS           Comma-separated mabox-dcs URLs (2+ AZs required)
  PATRONI_RESTAPI_CONNECT_ADDRESS  Reachable host:8008 for peers (/failsafe)
  PATRONI_RESTAPI_PASSWORD      Patroni REST API password (required)
  PG_CONNECT_ADDRESS            Reachable host:5432 for streaming replication
  PG_SUPERUSER_PASSWORD         PostgreSQL superuser password (required)
  PG_REPLICATION_PASSWORD       PostgreSQL replication password (required)
  PG_REWIND_PASSWORD            PostgreSQL pg_rewind password (required)
  WALG_S3_PREFIX                WAL-G S3/R2 archive prefix (e.g. s3://bucket/walg/ctrl)
  WALG_GS_PREFIX                WAL-G GCS archive prefix (alternative to WALG_S3_PREFIX)
  WALG_COMPRESSION_METHOD       lz4 | zstd | brotli (default: lz4)
  WALG_RETENTION_COUNT          Number of FULL base backups retained (default: 7)
  WATCHDOG_MODE                 required | automatic | off (default: required)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --role)
            ROLE="${2:?missing value for --role}"
            shift 2
            ;;
        --render-only)
            RENDER_ONLY=true
            shift
            ;;
        --install-walg)
            INSTALL_WALG=true
            shift
            ;;
        --output-dir)
            OUTPUT_DIR="${2:?missing value for --output-dir}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

require_env() {
    local var_name="$1"
    if [[ -z "${!var_name:-}" ]]; then
        echo "error: required environment variable ${var_name} is unset or empty" >&2
        exit 1
    fi
}

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "error: missing required command: $1" >&2
        exit 1
    fi
}

install_walg_tools() {
    if ! command -v envdir >/dev/null 2>&1; then
        if command -v apt-get >/dev/null 2>&1; then
            apt-get update -qq
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq daemontools curl ca-certificates
        else
            echo "error: 'envdir' (daemontools) is required and apt-get is unavailable" >&2
            exit 1
        fi
    fi

    if command -v wal-g >/dev/null 2>&1; then
        return 0
    fi

    local arch asset_arch url tmpdir
    arch="$(uname -m)"
    case "${arch}" in
        x86_64|amd64) asset_arch="amd64" ;;
        aarch64|arm64) asset_arch="aarch64" ;;
        *)
            echo "error: unsupported architecture for automatic wal-g install: ${arch}" >&2
            exit 1
            ;;
    esac
    require_cmd curl
    tmpdir="$(mktemp -d)"
    trap 'rm -rf "${tmpdir}"' RETURN
    url="https://github.com/wal-g/wal-g/releases/download/${WALG_VERSION}/wal-g-pg-24.04-${asset_arch}.tar.gz"
    echo "info: installing wal-g ${WALG_VERSION} (${asset_arch}) from ${url}"
    curl -fsSL "${url}" -o "${tmpdir}/wal-g-pg-24.04-${asset_arch}.tar.gz"
    curl -fsSL "${url}.sha256" -o "${tmpdir}/wal-g.sha256"
    (
        cd "${tmpdir}"
        expected_sha="$(awk '{print $1}' wal-g.sha256)"
        actual_sha="$(sha256sum "wal-g-pg-24.04-${asset_arch}.tar.gz" | awk '{print $1}')"
        if [[ -z "${expected_sha}" || "${expected_sha}" != "${actual_sha}" ]]; then
            echo "error: wal-g sha256 mismatch (expected=${expected_sha} actual=${actual_sha})" >&2
            exit 1
        fi
    )
    tar -xzf "${tmpdir}/wal-g-pg-24.04-${asset_arch}.tar.gz" -C "${tmpdir}"
    local bin_path
    bin_path="$(find "${tmpdir}" -maxdepth 2 -type f -name 'wal-g*' | head -n 1)"
    if [[ -z "${bin_path}" ]]; then
        echo "error: wal-g binary not found inside downloaded archive" >&2
        exit 1
    fi
    install -m 0755 "${bin_path}" /usr/local/bin/wal-g
    /usr/local/bin/wal-g --version
}

render_dcs() {
    require_env MABOX_DCS_NODE_ID
    require_env MABOX_DCS_ADVERTISE_URL
    require_env MABOX_DCS_ENDPOINT
    require_env MABOX_DCS_BUCKET

    local listen="${MABOX_DCS_LISTEN:-0.0.0.0:2379}"
    local backend="${MABOX_DCS_BACKEND:-s3}"

    mkdir -p "${OUTPUT_DIR}"
    local env_file="${OUTPUT_DIR}/mabox-dcs.env"
    umask 077
    cat >"${env_file}" <<EOF
MABOX_DCS_LISTEN=${listen}
MABOX_DCS_NODE_ID=${MABOX_DCS_NODE_ID}
MABOX_DCS_ADVERTISE_URL=${MABOX_DCS_ADVERTISE_URL}
MABOX_DCS_BACKEND=${backend}
MABOX_DCS_ENDPOINT=${MABOX_DCS_ENDPOINT}
MABOX_DCS_BUCKET=${MABOX_DCS_BUCKET}
MABOX_DCS_REGION=${MABOX_DCS_REGION:-}
EOF
    chmod 0600 "${env_file}"
    echo "rendered ${env_file}"

    if [[ "${RENDER_ONLY}" == "true" ]]; then
        return 0
    fi

    install -m 0644 "${SCRIPT_DIR}/systemd/mabox-dcs.service" /etc/systemd/system/mabox-dcs.service
    systemctl daemon-reload
    systemctl enable --now mabox-dcs.service
}

render_pg() {
    require_cmd python3
    require_env PATRONI_NAME
    require_env MABOX_AVAILABILITY_ZONE
    require_env MABOX_DCS_ENDPOINTS
    require_env PATRONI_RESTAPI_CONNECT_ADDRESS
    require_env PATRONI_RESTAPI_PASSWORD
    require_env PG_CONNECT_ADDRESS
    require_env PG_SUPERUSER_PASSWORD
    require_env PG_REPLICATION_PASSWORD
    require_env PG_REWIND_PASSWORD
    if [[ -z "${WALG_S3_PREFIX:-}" && -z "${WALG_GS_PREFIX:-}" ]]; then
        echo "error: required environment variable WALG_S3_PREFIX or WALG_GS_PREFIX is unset or empty" >&2
        exit 1
    fi

    export PATRONI_SCOPE="${PATRONI_SCOPE:-mabox-control-pg}"
    export PATRONI_RESTAPI_LISTEN="${PATRONI_RESTAPI_LISTEN:-0.0.0.0:8008}"
    export PATRONI_RESTAPI_USER="${PATRONI_RESTAPI_USER:-patroni}"
    export PG_LISTEN_ADDRESS="${PG_LISTEN_ADDRESS:-0.0.0.0:5432}"
    export PG_DATA_DIR="${PG_DATA_DIR:-/var/lib/postgresql/17/mabox}"
    export PG_BIN_DIR="${PG_BIN_DIR:-/usr/lib/postgresql/17/bin}"
    export PG_CLUSTER_CIDR="${PG_CLUSTER_CIDR:-10.0.0.0/8}"
    export PG_REPLICATION_USER="${PG_REPLICATION_USER:-replicator}"
    export PG_REWIND_USER="${PG_REWIND_USER:-rewind_user}"
    export PG_SSL_ENABLED="${PG_SSL_ENABLED:-on}"
    export PG_SSL_CERT_FILE="${PG_SSL_CERT_FILE:-/etc/mabox/certs/pg-server.crt}"
    export PG_SSL_KEY_FILE="${PG_SSL_KEY_FILE:-/etc/mabox/certs/pg-server.key}"
    export PG_SSL_CA_FILE="${PG_SSL_CA_FILE:-/etc/mabox/certs/ca.pem}"
    export PG_SHARED_BUFFERS="${PG_SHARED_BUFFERS:-2GB}"
    export PG_EFFECTIVE_CACHE_SIZE="${PG_EFFECTIVE_CACHE_SIZE:-6GB}"
    export WATCHDOG_MODE="${WATCHDOG_MODE:-required}"
    export WATCHDOG_DEVICE="${WATCHDOG_DEVICE:-/dev/watchdog}"
    local walg_compression="${WALG_COMPRESSION_METHOD:-lz4}"
    local walg_delta_steps="${WALG_DELTA_MAX_STEPS:-6}"
    local walg_retention="${WALG_RETENTION_COUNT:-7}"

    if [[ "${RENDER_ONLY}" != "true" ]]; then
        if [[ "${INSTALL_WALG}" == "true" ]]; then
            install_walg_tools
        fi
        require_cmd wal-g
        require_cmd envdir
    fi

    if [[ "${RENDER_ONLY}" != "true" && "${WATCHDOG_MODE}" == "required" && ! -e "${WATCHDOG_DEVICE}" ]]; then
        echo "error: WATCHDOG_MODE=required but ${WATCHDOG_DEVICE} is missing (load softdog or hardware watchdog)" >&2
        exit 1
    fi

    mkdir -p "${OUTPUT_DIR}" "${OUTPUT_DIR}/walg.d"
    chmod 0700 "${OUTPUT_DIR}/walg.d"

    local out_patroni="${OUTPUT_DIR}/patroni.yml"
    umask 077
    python3 - "${SCRIPT_DIR}/patroni.yml.tmpl" "${out_patroni}" <<'PY'
import os
import re
import sys
from pathlib import Path

tmpl_path = Path(sys.argv[1])
out_path = Path(sys.argv[2])
text = tmpl_path.read_text(encoding="utf-8")

def replace(match: re.Match[str]) -> str:
    key = match.group(1)
    if key == "MABOX_DCS_ENDPOINTS":
        parts = [p.strip() for p in os.environ[key].split(",") if p.strip()]
        if not parts:
            raise SystemExit("MABOX_DCS_ENDPOINTS must contain at least one URL")
        return "[" + ", ".join(f'"{p}"' for p in parts) + "]"
    if key not in os.environ:
        raise SystemExit(f"missing template variable: {key}")
    return os.environ[key]

rendered = re.sub(r"\$\{([A-Z0-9_]+)\}", replace, text)
out_path.write_text(rendered, encoding="utf-8")
PY
    chmod 0600 "${out_patroni}"

    if [[ -n "${WALG_S3_PREFIX:-}" ]]; then
        printf '%s' "${WALG_S3_PREFIX}" >"${OUTPUT_DIR}/walg.d/WALG_S3_PREFIX"
    fi
    if [[ -n "${WALG_GS_PREFIX:-}" ]]; then
        printf '%s' "${WALG_GS_PREFIX}" >"${OUTPUT_DIR}/walg.d/WALG_GS_PREFIX"
    fi
    if [[ -n "${GOOGLE_APPLICATION_CREDENTIALS:-}" ]]; then
        printf '%s' "${GOOGLE_APPLICATION_CREDENTIALS}" >"${OUTPUT_DIR}/walg.d/GOOGLE_APPLICATION_CREDENTIALS"
    fi
    if [[ -n "${AWS_ENDPOINT:-}" ]]; then
        printf '%s' "${AWS_ENDPOINT}" >"${OUTPUT_DIR}/walg.d/AWS_ENDPOINT"
    fi
    if [[ -n "${AWS_REGION:-}" ]]; then
        printf '%s' "${AWS_REGION}" >"${OUTPUT_DIR}/walg.d/AWS_REGION"
    fi
    if [[ -n "${AWS_S3_FORCE_PATH_STYLE:-}" ]]; then
        printf '%s' "${AWS_S3_FORCE_PATH_STYLE}" >"${OUTPUT_DIR}/walg.d/AWS_S3_FORCE_PATH_STYLE"
    fi
    if [[ -n "${AWS_ACCESS_KEY_ID:-}" ]]; then
        printf '%s' "${AWS_ACCESS_KEY_ID}" >"${OUTPUT_DIR}/walg.d/AWS_ACCESS_KEY_ID"
    fi
    if [[ -n "${AWS_SECRET_ACCESS_KEY:-}" ]]; then
        printf '%s' "${AWS_SECRET_ACCESS_KEY}" >"${OUTPUT_DIR}/walg.d/AWS_SECRET_ACCESS_KEY"
    fi
    printf '%s' "${walg_compression}" >"${OUTPUT_DIR}/walg.d/WALG_COMPRESSION_METHOD"
    printf '%s' "${walg_delta_steps}" >"${OUTPUT_DIR}/walg.d/WALG_DELTA_MAX_STEPS"
    printf '%s' "${PG_DATA_DIR}" >"${OUTPUT_DIR}/walg.d/PGDATA"
    printf '%s' "/var/run/postgresql" >"${OUTPUT_DIR}/walg.d/PGHOST"
    printf '%s' "postgres" >"${OUTPUT_DIR}/walg.d/PGUSER"
    chmod 0600 "${OUTPUT_DIR}/walg.d/"*

    local backup_env="${OUTPUT_DIR}/walg-backup.env"
    cat >"${backup_env}" <<EOF
WALG_ENV_DIR=${OUTPUT_DIR}/walg.d
PG_DATA_DIR=${PG_DATA_DIR}
WALG_RETENTION_COUNT=${walg_retention}
PG_HOST=/var/run/postgresql
PG_PORT=5432
PG_USER=postgres
EOF
    chmod 0600 "${backup_env}"

    echo "rendered ${out_patroni}, ${backup_env}, and ${OUTPUT_DIR}/walg.d"

    if [[ "${RENDER_ONLY}" == "true" ]]; then
        return 0
    fi

    install -d -m 0755 /opt/mabox/postgres
    install -m 0644 "${SCRIPT_DIR}/patroni_mabox_dcs.py" /opt/mabox/postgres/patroni_mabox_dcs.py
    install -m 0755 "${SCRIPT_DIR}/walg-backup-primary.sh" /opt/mabox/postgres/walg-backup-primary.sh
    install -m 0755 "${SCRIPT_DIR}/restore-control-pg-pitr.sh" /opt/mabox/postgres/restore-control-pg-pitr.sh
    install -m 0644 "${SCRIPT_DIR}/systemd/mabox-control-pg.service" /etc/systemd/system/mabox-control-pg.service
    install -m 0644 "${SCRIPT_DIR}/systemd/mabox-pg-walg-backup.service" /etc/systemd/system/mabox-pg-walg-backup.service
    install -m 0644 "${SCRIPT_DIR}/systemd/mabox-pg-walg-backup.timer" /etc/systemd/system/mabox-pg-walg-backup.timer
    chown -R postgres:postgres "${out_patroni}" "${backup_env}" "${OUTPUT_DIR}/walg.d"
    if [[ -e "${WATCHDOG_DEVICE}" ]]; then
        chown postgres:postgres "${WATCHDOG_DEVICE}"
        chmod 0660 "${WATCHDOG_DEVICE}"
    fi
    systemctl daemon-reload
    systemctl enable --now mabox-control-pg.service
    systemctl enable --now mabox-pg-walg-backup.timer
}

render_wal_receiver() {
    require_env PG_WAL_RECEIVER_CONNINFO
    local wal_dir="${PG_WAL_RECEIVER_DIR:-/var/lib/postgresql/17/wal-receiver}"
    local slot="${PG_WAL_RECEIVER_SLOT:-mabox_sync_witness}"

    mkdir -p "${OUTPUT_DIR}"
    local env_file="${OUTPUT_DIR}/control-pg-wal-receiver.env"
    umask 077
    cat >"${env_file}" <<EOF
PG_WAL_RECEIVER_DIR=${wal_dir}
PG_WAL_RECEIVER_SLOT=${slot}
PG_WAL_RECEIVER_CONNINFO=${PG_WAL_RECEIVER_CONNINFO}
EOF
    chmod 0600 "${env_file}"
    echo "rendered ${env_file}"

    if [[ "${RENDER_ONLY}" == "true" ]]; then
        return 0
    fi

    install -m 0644 "${SCRIPT_DIR}/systemd/mabox-control-pg-wal-receiver.service" \
        /etc/systemd/system/mabox-control-pg-wal-receiver.service
    chown postgres:postgres "${env_file}"
    systemctl daemon-reload
    systemctl enable --now mabox-control-pg-wal-receiver.service
}

case "${ROLE}" in
    dcs)
        render_dcs
        ;;
    pg)
        render_pg
        ;;
    wal-receiver)
        render_wal_receiver
        ;;
    *)
        echo "error: unsupported --role '${ROLE}' (expected: dcs, pg, or wal-receiver)" >&2
        exit 2
        ;;
esac
