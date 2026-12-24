#!/usr/bin/env bash
# ==============================================================================
# Primary-Only Periodic WAL-G Base Backup & Retention Pruning (#196)
# ==============================================================================
# Invoked by `mabox-pg-walg-backup.timer` across all Patroni HA hosts.
# Automatically checks `pg_is_in_recovery()` so standbys exit 0 cleanly while
# only the current Patroni primary runs `wal-g backup-push` + retention pruning.

set -euo pipefail

WALG_ENV_DIR="${WALG_ENV_DIR:-/etc/mabox/walg.d}"
PG_DATA_DIR="${PG_DATA_DIR:-/var/lib/postgresql/17/mabox}"
WALG_RETENTION_COUNT="${WALG_RETENTION_COUNT:-7}"
PG_HOST="${PG_HOST:-/var/run/postgresql}"
PG_PORT="${PG_PORT:-5432}"
PG_USER="${PG_USER:-postgres}"
DRY_RUN=false
SKIP_RECOVERY_CHECK=false

usage() {
    cat <<'EOF'
Usage: deploy/postgres/walg-backup-primary.sh [OPTIONS]

Options:
  --env-dir <DIR>            WAL-G envdir path (default: /etc/mabox/walg.d)
  --pg-data-dir <DIR>        PostgreSQL PGDATA directory
  --retention-count <N>      Number of FULL base backups to retain (default: 7)
  --pg-host <HOST>           PostgreSQL socket dir or host (default: /var/run/postgresql)
  --pg-port <PORT>           PostgreSQL port (default: 5432)
  --pg-user <USER>           PostgreSQL superuser role (default: postgres)
  --skip-recovery-check      Skip `pg_is_in_recovery()` check (standalone DR drills)
  --dry-run                  Validate envdir and print commands without executing
  -h, --help                 Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --env-dir)
            WALG_ENV_DIR="${2:?missing value for --env-dir}"
            shift 2
            ;;
        --pg-data-dir)
            PG_DATA_DIR="${2:?missing value for --pg-data-dir}"
            shift 2
            ;;
        --retention-count)
            WALG_RETENTION_COUNT="${2:?missing value for --retention-count}"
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
        --skip-recovery-check)
            SKIP_RECOVERY_CHECK=true
            shift
            ;;
        --dry-run)
            DRY_RUN=true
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

if ! [[ "${WALG_RETENTION_COUNT}" =~ ^[1-9][0-9]*$ ]]; then
    echo "error: WALG_RETENTION_COUNT must be a positive integer, got '${WALG_RETENTION_COUNT}'" >&2
    exit 1
fi

if [[ ! -d "${WALG_ENV_DIR}" ]]; then
    echo "error: WAL-G envdir does not exist: ${WALG_ENV_DIR}" >&2
    exit 1
fi

if [[ ! -s "${WALG_ENV_DIR}/WALG_S3_PREFIX" && ! -s "${WALG_ENV_DIR}/WALG_GS_PREFIX" ]]; then
    echo "error: ${WALG_ENV_DIR} must contain non-empty WALG_S3_PREFIX or WALG_GS_PREFIX" >&2
    exit 1
fi

if [[ "${DRY_RUN}" == "true" ]]; then
    echo "dry-run: envdir=${WALG_ENV_DIR} pgdata=${PG_DATA_DIR} retain_full=${WALG_RETENTION_COUNT}"
    echo "dry-run: check psql -h ${PG_HOST} -p ${PG_PORT} -U ${PG_USER} -d postgres -tAc 'SELECT pg_is_in_recovery();'"
    echo "dry-run: envdir ${WALG_ENV_DIR} wal-g backup-push ${PG_DATA_DIR}"
    echo "dry-run: envdir ${WALG_ENV_DIR} wal-g delete retain FULL ${WALG_RETENTION_COUNT} --confirm"
    exit 0
fi

for cmd in envdir wal-g; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "error: missing required command: ${cmd}" >&2
        exit 1
    fi
done

if [[ "${SKIP_RECOVERY_CHECK}" != "true" ]]; then
    if ! command -v psql >/dev/null 2>&1; then
        echo "error: missing required command: psql" >&2
        exit 1
    fi
    in_recovery="$(psql -h "${PG_HOST}" -p "${PG_PORT}" -U "${PG_USER}" -d postgres -tAc "SELECT pg_is_in_recovery();" | tr -d '[:space:]')"
    if [[ "${in_recovery}" == "t" ]]; then
        echo "info: PostgreSQL node is a standby (pg_is_in_recovery=t); skipping wal-g backup-push cleanly"
        exit 0
    fi
    if [[ "${in_recovery}" != "f" ]]; then
        echo "error: unexpected pg_is_in_recovery() output '${in_recovery}'" >&2
        exit 1
    fi
fi

echo "info: starting wal-g base backup push for ${PG_DATA_DIR}"
envdir "${WALG_ENV_DIR}" wal-g backup-push "${PG_DATA_DIR}"
echo "info: pruning old base backups, retaining latest ${WALG_RETENTION_COUNT} FULL backups"
envdir "${WALG_ENV_DIR}" wal-g delete retain FULL "${WALG_RETENTION_COUNT}" --confirm
echo "info: wal-g base backup and retention pruning completed"
