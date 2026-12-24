#!/usr/bin/env bash
# ==============================================================================
# Cold PITR Disaster-Recovery Restore Script for Control-Plane PG (#196)
# ==============================================================================
# Rebuilds PostgreSQL 17 from scratch using WAL-G base backups + archived WAL
# segments stored in same-region S3 / R2 / GCS object storage:
#
#   --mode standalone  Direct cold rebuild of PGDATA (`wal-g backup-fetch` +
#                      `recovery.signal` + `wal-g wal-fetch` PITR replay).
#   --mode patroni     Renders a Patroni `bootstrap.method: walg` cold-rebuild
#                      config overlay so a 3-AZ Patroni cluster bootstraps
#                      authoritatively from WAL-G after total cluster loss.
#
# Use `--render-only --output-dir <DIR>` to validate and render recovery configs
# without modifying any live PostgreSQL data directory (CI & DR rehearsal safe).

set -euo pipefail

MODE="standalone"
WALG_ENV_DIR="${WALG_ENV_DIR:-/etc/mabox/walg.d}"
PG_DATA_DIR="${PG_DATA_DIR:-/var/lib/postgresql/17/mabox}"
PG_BIN_DIR="${PG_BIN_DIR:-/usr/lib/postgresql/17/bin}"
BACKUP_NAME="${WALG_BACKUP_NAME:-LATEST}"
TARGET_TIME=""
TARGET_LSN=""
TARGET_INCLUSIVE="true"
TARGET_ACTION="promote"
PATRONI_BASE_CONFIG="/etc/mabox/patroni.yml"
OUTPUT_DIR=""
RENDER_ONLY=false
FORCE_EMPTY_PGDATA=false
START_PG=false
WAIT_PROMOTE_SECS=120
PG_PORT="${PG_PORT:-5432}"
PG_HOST="${PG_HOST:-/var/run/postgresql}"
PG_USER="${PG_USER:-postgres}"

usage() {
    cat <<'EOF'
Usage: deploy/postgres/restore-control-pg-pitr.sh [OPTIONS]

Options:
  --mode <standalone|patroni>  Cold restore mode (default: standalone)
  --env-dir <DIR>              WAL-G envdir path (default: /etc/mabox/walg.d)
  --pg-data-dir <DIR>          Target PostgreSQL PGDATA directory
  --pg-bin-dir <DIR>           PostgreSQL binaries directory (default: /usr/lib/postgresql/17/bin)
  --backup-name <NAME>         WAL-G base backup name or LATEST (default: LATEST)
  --target-time <ISO8601>      Optional PITR recovery_target_time (e.g. '2026-12-24 09:30:00+00')
  --target-lsn <LSN>           Optional PITR recovery_target_lsn (mutually exclusive with --target-time)
  --target-inclusive <t|f>     recovery_target_inclusive: true|false (default: true)
  --target-action <ACTION>     promote | pause | shutdown (default: promote)
  --patroni-config <FILE>      Base Patroni YAML for --mode patroni (default: /etc/mabox/patroni.yml)
  --output-dir <DIR>           Output directory for rendered recovery configs
  --force-wipe-pgdata          Allow wiping an existing non-empty PGDATA before backup-fetch
  --start-pg                   Start PostgreSQL after backup-fetch & wait for promotion (standalone)
  --wait-promote-secs <N>      Max seconds to wait for pg_is_in_recovery()=f (default: 120)
  --pg-host <HOST>             Socket dir / host for promotion check (default: /var/run/postgresql)
  --pg-port <PORT>             Port for promotion check (default: 5432)
  --pg-user <USER>             Superuser role for promotion check (default: postgres)
  --render-only                Render recovery.conf / Patroni PITR YAML without running wal-g
  -h, --help                   Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode)
            MODE="${2:?missing value for --mode}"
            shift 2
            ;;
        --env-dir)
            WALG_ENV_DIR="${2:?missing value for --env-dir}"
            shift 2
            ;;
        --pg-data-dir)
            PG_DATA_DIR="${2:?missing value for --pg-data-dir}"
            shift 2
            ;;
        --pg-bin-dir)
            PG_BIN_DIR="${2:?missing value for --pg-bin-dir}"
            shift 2
            ;;
        --backup-name)
            BACKUP_NAME="${2:?missing value for --backup-name}"
            shift 2
            ;;
        --target-time)
            TARGET_TIME="${2:?missing value for --target-time}"
            shift 2
            ;;
        --target-lsn)
            TARGET_LSN="${2:?missing value for --target-lsn}"
            shift 2
            ;;
        --target-inclusive)
            TARGET_INCLUSIVE="${2:?missing value for --target-inclusive}"
            shift 2
            ;;
        --target-action)
            TARGET_ACTION="${2:?missing value for --target-action}"
            shift 2
            ;;
        --patroni-config)
            PATRONI_BASE_CONFIG="${2:?missing value for --patroni-config}"
            shift 2
            ;;
        --output-dir)
            OUTPUT_DIR="${2:?missing value for --output-dir}"
            shift 2
            ;;
        --force-wipe-pgdata)
            FORCE_EMPTY_PGDATA=true
            shift
            ;;
        --start-pg)
            START_PG=true
            shift
            ;;
        --wait-promote-secs)
            WAIT_PROMOTE_SECS="${2:?missing value for --wait-promote-secs}"
            shift 2
            ;;
        --pg-host)
            PG_HOST="${2:?missing value for --pg-host}"
            shift 2
            ;;
        --pg-port)
            PG_PORT="${2:?missing value for --pg-port}"
            shift 2
            ;;
        --pg-user)
            PG_USER="${2:?missing value for --pg-user}"
            shift 2
            ;;
        --render-only)
            RENDER_ONLY=true
            shift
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

if [[ -n "${TARGET_TIME}" && -n "${TARGET_LSN}" ]]; then
    echo "error: --target-time and --target-lsn are mutually exclusive" >&2
    exit 2
fi

case "${TARGET_ACTION}" in
    promote|pause|shutdown) ;;
    *)
        echo "error: --target-action must be promote, pause, or shutdown (got '${TARGET_ACTION}')" >&2
        exit 2
        ;;
esac

case "${TARGET_INCLUSIVE}" in
    true|false) ;;
    *)
        echo "error: --target-inclusive must be true or false (got '${TARGET_INCLUSIVE}')" >&2
        exit 2
        ;;
esac

if [[ ! -d "${WALG_ENV_DIR}" ]]; then
    echo "error: WAL-G envdir does not exist: ${WALG_ENV_DIR}" >&2
    exit 1
fi
if [[ ! -s "${WALG_ENV_DIR}/WALG_S3_PREFIX" && ! -s "${WALG_ENV_DIR}/WALG_GS_PREFIX" ]]; then
    echo "error: ${WALG_ENV_DIR} must contain non-empty WALG_S3_PREFIX or WALG_GS_PREFIX" >&2
    exit 1
fi

RESTORE_CMD="envdir ${WALG_ENV_DIR} wal-g wal-fetch %f %p"

render_recovery_auto_conf() {
    local target_file="$1"
    {
        echo "# Generated by deploy/postgres/restore-control-pg-pitr.sh (#196)"
        echo "restore_command = '${RESTORE_CMD}'"
        echo "recovery_target_timeline = 'latest'"
        echo "recovery_target_action = '${TARGET_ACTION}'"
        if [[ -n "${TARGET_TIME}" ]]; then
            echo "recovery_target_time = '${TARGET_TIME}'"
            echo "recovery_target_inclusive = '${TARGET_INCLUSIVE}'"
        elif [[ -n "${TARGET_LSN}" ]]; then
            echo "recovery_target_lsn = '${TARGET_LSN}'"
            echo "recovery_target_inclusive = '${TARGET_INCLUSIVE}'"
        fi
    } >"${target_file}"
}

render_patroni_pitr_config() {
    local out_dir="${OUTPUT_DIR:-/etc/mabox}"
    mkdir -p "${out_dir}"
    local out_yaml="${out_dir}/patroni-pitr.yml"
    local base_cfg="${PATRONI_BASE_CONFIG}"

    if [[ ! -r "${base_cfg}" ]]; then
        echo "error: Patroni base config not found or unreadable: ${base_cfg}" >&2
        exit 1
    fi

    python3 - "${base_cfg}" "${out_yaml}" "${WALG_ENV_DIR}" "${BACKUP_NAME}" "${TARGET_TIME}" "${TARGET_LSN}" "${TARGET_INCLUSIVE}" "${TARGET_ACTION}" <<'PY'
import sys
from pathlib import Path

base_path = Path(sys.argv[1])
out_path = Path(sys.argv[2])
walg_env_dir = sys.argv[3]
backup_name = sys.argv[4]
target_time = sys.argv[5]
target_lsn = sys.argv[6]
target_inclusive = sys.argv[7]
target_action = sys.argv[8]

base_text = base_path.read_text(encoding="utf-8")
if "bootstrap:" not in base_text:
    raise SystemExit("base patroni.yml is missing 'bootstrap:' section")

lines = [
    "  method: walg",
    "  walg:",
    f"    command: envdir {walg_env_dir} wal-g backup-fetch",
    f"    keep_existing_recovery_conf: false",
    "    no_params: true",
    "    recovery_conf:",
    f"      restore_command: envdir {walg_env_dir} wal-g wal-fetch %f %p",
    "      recovery_target_timeline: latest",
    f"      recovery_target_action: {target_action}",
]
if backup_name != "LATEST":
    lines[2] = f"    command: envdir {walg_env_dir} wal-g backup-fetch --backup-name {backup_name}"
if target_time:
    lines.append(f"      recovery_target_time: '{target_time}'")
    lines.append(f"      recovery_target_inclusive: '{target_inclusive}'")
elif target_lsn:
    lines.append(f"      recovery_target_lsn: '{target_lsn}'")
    lines.append(f"      recovery_target_inclusive: '{target_inclusive}'")

snippet = "\n".join(lines) + "\n"
patched = base_text.replace("bootstrap:\n", "bootstrap:\n" + snippet, 1)
out_path.write_text(patched, encoding="utf-8")
PY
    chmod 0600 "${out_yaml}"
    echo "rendered Patroni WAL-G PITR bootstrap config: ${out_yaml}"
}

run_standalone_pitr() {
    if [[ "${RENDER_ONLY}" == "true" ]]; then
        local out_dir="${OUTPUT_DIR:-/tmp/mabox-pg-pitr-render}"
        mkdir -p "${out_dir}"
        render_recovery_auto_conf "${out_dir}/postgresql.pitr.auto.conf"
        touch "${out_dir}/recovery.signal"
        echo "rendered standalone PITR recovery artifacts under ${out_dir}"
        echo "dry-run command: envdir ${WALG_ENV_DIR} wal-g backup-fetch ${PG_DATA_DIR} ${BACKUP_NAME}"
        return 0
    fi

    for cmd in envdir wal-g; do
        if ! command -v "${cmd}" >/dev/null 2>&1; then
            echo "error: missing required command: ${cmd}" >&2
            exit 1
        fi
    done

    if [[ -d "${PG_DATA_DIR}" ]] && [[ -n "$(ls -A "${PG_DATA_DIR}" 2>/dev/null || true)" ]]; then
        if [[ "${FORCE_EMPTY_PGDATA}" != "true" ]]; then
            echo "error: PGDATA '${PG_DATA_DIR}' is non-empty; pass --force-wipe-pgdata to confirm cold rebuild" >&2
            exit 1
        fi
        rm -rf "${PG_DATA_DIR:?}"/*
    fi
    mkdir -p "${PG_DATA_DIR}"
    chmod 0700 "${PG_DATA_DIR}"

    echo "info: fetching WAL-G base backup '${BACKUP_NAME}' into ${PG_DATA_DIR}"
    envdir "${WALG_ENV_DIR}" wal-g backup-fetch "${PG_DATA_DIR}" "${BACKUP_NAME}"

    # Remove any standby.signal left from a standby snapshot; write recovery.signal
    # plus PITR parameters so PG replays WAL from OSS and promotes cleanly.
    rm -f "${PG_DATA_DIR}/standby.signal"
    touch "${PG_DATA_DIR}/recovery.signal"
    render_recovery_auto_conf "${PG_DATA_DIR}/postgresql.auto.conf"
    chmod 0700 "${PG_DATA_DIR}"
    chmod 0600 "${PG_DATA_DIR}/postgresql.auto.conf"

    echo "info: cold PITR data directory prepared at ${PG_DATA_DIR}"

    if [[ "${START_PG}" == "true" ]]; then
        local pg_ctl="${PG_BIN_DIR}/pg_ctl"
        if [[ ! -x "${pg_ctl}" ]]; then
            pg_ctl="$(command -v pg_ctl || true)"
        fi
        if [[ -z "${pg_ctl}" ]]; then
            echo "error: pg_ctl not found under ${PG_BIN_DIR} or PATH" >&2
            exit 1
        fi
        "${pg_ctl}" -D "${PG_DATA_DIR}" -l "${PG_DATA_DIR}/pitr-restore.log" -o "-p ${PG_PORT} -k ${PG_HOST}" start
        local deadline=$((SECONDS + WAIT_PROMOTE_SECS))
        while (( SECONDS < deadline )); do
            if in_rec="$(psql -h "${PG_HOST}" -p "${PG_PORT}" -U "${PG_USER}" -d postgres -tAc "SELECT pg_is_in_recovery();" 2>/dev/null | tr -d '[:space:]')"; then
                if [[ "${in_rec}" == "f" ]]; then
                    echo "info: PostgreSQL PITR recovery complete and promoted to primary"
                    return 0
                fi
            fi
            sleep 1
        done
        echo "error: timed out after ${WAIT_PROMOTE_SECS}s waiting for PITR promotion" >&2
        tail -n 40 "${PG_DATA_DIR}/pitr-restore.log" >&2 || true
        exit 1
    fi
}

case "${MODE}" in
    standalone)
        run_standalone_pitr
        ;;
    patroni)
        render_patroni_pitr_config
        ;;
    *)
        echo "error: unsupported --mode '${MODE}' (expected: standalone or patroni)" >&2
        exit 2
        ;;
esac
