#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

require_value() {
    local name="$1"
    if [[ -z "${!name:-}" ]]; then
        printf 'Missing required setting: %s\n' "$name" >&2
        exit 2
    fi
}

: "${AEGIS_CONTROLLER_RUNTIME_UNIT:=aegis.service}"
: "${AEGIS_BACKUP_USER:=aegis}"
: "${AEGIS_PYTHON:=/usr/bin/python3}"
: "${AEGIS_RETENTION_COUNT:=30}"
: "${AEGIS_CONTROLLER_LEASE_GRACE_SECONDS:=60}"
: "${AEGIS_SFTP_PORT:=22}"
: "${AEGIS_SFTP_TIMEOUT_SECONDS:=45}"

for name in \
    AEGIS_WORKDIR AEGIS_PKI_DIR AEGIS_BACKUP_DIR \
    AEGIS_CA_PASSPHRASE_FILE AEGIS_BACKUP_PASSPHRASE_FILE \
    AEGIS_NODE_REGISTRY AEGIS_DESIRED_STATE_DB AEGIS_SCHEDULER_DB; do
    require_value "$name"
done

if [[ ! -d "$AEGIS_WORKDIR" ]]; then
    printf 'AEGIS_WORKDIR is not a directory: %s\n' "$AEGIS_WORKDIR" >&2
    exit 2
fi
if [[ ! "$AEGIS_RETENTION_COUNT" =~ ^[1-9][0-9]*$ ]]; then
    printf 'AEGIS_RETENTION_COUNT must be a positive integer\n' >&2
    exit 2
fi
if [[ ! "$AEGIS_CONTROLLER_LEASE_GRACE_SECONDS" =~ ^[0-9]+$ ]]; then
    printf 'AEGIS_CONTROLLER_LEASE_GRACE_SECONDS must be a non-negative integer\n' >&2
    exit 2
fi

was_active=0
if systemctl is-active --quiet "$AEGIS_CONTROLLER_RUNTIME_UNIT"; then
    was_active=1
fi

restart_runtime() {
    local exit_code=$?
    trap - EXIT
    if (( was_active )); then
        if ! systemctl start "$AEGIS_CONTROLLER_RUNTIME_UNIT"; then
            printf 'ERROR: failed to restart %s after paired backup\n' "$AEGIS_CONTROLLER_RUNTIME_UNIT" >&2
            exit_code=1
        fi
    fi
    exit "$exit_code"
}
trap restart_runtime EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if (( was_active )); then
    systemctl stop "$AEGIS_CONTROLLER_RUNTIME_UNIT"
    sleep "$AEGIS_CONTROLLER_LEASE_GRACE_SECONDS"
fi

args=(
    backup-once
    --pki-dir "$AEGIS_PKI_DIR"
    --backup-dir "$AEGIS_BACKUP_DIR"
    --ca-passphrase-file "$AEGIS_CA_PASSPHRASE_FILE"
    --backup-passphrase-file "$AEGIS_BACKUP_PASSPHRASE_FILE"
    --node-registry "$AEGIS_NODE_REGISTRY"
    --desired-state-db "$AEGIS_DESIRED_STATE_DB"
    --scheduler-db "$AEGIS_SCHEDULER_DB"
    --controller-runtime-stopped
    --retention-count "$AEGIS_RETENTION_COUNT"
)

if [[ -n "${AEGIS_ENROLLMENT_DB:-}" ]]; then
    args+=(--enrollment-db "$AEGIS_ENROLLMENT_DB")
fi

sftp_values=("${AEGIS_SFTP_HOST:-}" "${AEGIS_SFTP_USER:-}" "${AEGIS_SFTP_DIR:-}" "${AEGIS_SFTP_IDENTITY_FILE:-}" "${AEGIS_SFTP_KNOWN_HOSTS_FILE:-}")
sftp_any=0
for value in "${sftp_values[@]}"; do
    if [[ -n "$value" ]]; then sftp_any=1; fi
done
if (( sftp_any )); then
    for name in AEGIS_SFTP_HOST AEGIS_SFTP_USER AEGIS_SFTP_DIR AEGIS_SFTP_IDENTITY_FILE AEGIS_SFTP_KNOWN_HOSTS_FILE; do
        require_value "$name"
    done
    args+=(
        --sftp-host "$AEGIS_SFTP_HOST"
        --sftp-user "$AEGIS_SFTP_USER"
        --sftp-dir "$AEGIS_SFTP_DIR"
        --sftp-identity-file "$AEGIS_SFTP_IDENTITY_FILE"
        --sftp-known-hosts-file "$AEGIS_SFTP_KNOWN_HOSTS_FILE"
        --sftp-port "$AEGIS_SFTP_PORT"
        --sftp-timeout-seconds "$AEGIS_SFTP_TIMEOUT_SECONDS"
    )
fi

cd "$AEGIS_WORKDIR"
python_path="${AEGIS_PYTHONPATH:-$AEGIS_WORKDIR}"
runuser -u "$AEGIS_BACKUP_USER" -- env PYTHONPATH="$python_path" \
    "$AEGIS_PYTHON" -m control_plane.pki_backup_cli "${args[@]}"
