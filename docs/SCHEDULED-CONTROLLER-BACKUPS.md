# Scheduled paired controller recovery backups

The paired backup CLI already requires all three controller stores and the
explicit `--controller-runtime-stopped` acknowledgement. The systemd wrapper
and timer in this directory make that safe offline sequence schedulable.

## Install

1. Install AEGIS and its Python dependencies for the service account (default
   user: `aegis`).
2. Copy `deploy/systemd/aegis-controller-backup.service` and
   `deploy/systemd/aegis-controller-backup.timer` into
   `/etc/systemd/system/`.
3. Install `scripts/aegis-controller-backup.sh` as
   `/usr/local/libexec/aegis-controller-backup.sh` and make it executable.
4. Create `/etc/aegis/controller-backup.env`, owned by root and mode 0600.
   Configure all required paths:

```ini
AEGIS_CONTROLLER_RUNTIME_UNIT=aegis.service
AEGIS_BACKUP_USER=aegis
AEGIS_WORKDIR=/opt/aegis
AEGIS_PYTHON=/usr/bin/python3
AEGIS_PKI_DIR=/var/lib/aegis/pki
AEGIS_BACKUP_DIR=/var/lib/aegis/recovery-backups
AEGIS_CA_PASSPHRASE_FILE=/etc/aegis/secrets/ca-passphrase
AEGIS_BACKUP_PASSPHRASE_FILE=/etc/aegis/secrets/backup-passphrase
AEGIS_NODE_REGISTRY=/var/lib/aegis/nodes.json
AEGIS_DESIRED_STATE_DB=/var/lib/aegis/state.sqlite
AEGIS_SCHEDULER_DB=/var/lib/aegis/scheduler.sqlite
AEGIS_ENROLLMENT_DB=/var/lib/aegis/enrollment.sqlite
AEGIS_RETENTION_COUNT=30
AEGIS_CONTROLLER_LEASE_GRACE_SECONDS=60

# Optional off-host replication; if any are set, all five are required.
AEGIS_SFTP_HOST=backup.example.net
AEGIS_SFTP_USER=aegis-backup
AEGIS_SFTP_DIR=/srv/aegis-recovery
AEGIS_SFTP_IDENTITY_FILE=/etc/aegis/ssh/backup_ed25519
AEGIS_SFTP_KNOWN_HOSTS_FILE=/etc/aegis/ssh/known_hosts
AEGIS_SFTP_PORT=22
AEGIS_SFTP_TIMEOUT_SECONDS=45
```

5. Ensure the backup service account can read the CA/backup passphrase files,
   the node registry and SQLite stores, and can write the backup directory.
   The CLI enforces owner-only permissions on passphrase files on POSIX hosts.
6. Enable the timer:

```sh
systemctl daemon-reload
systemctl enable --now aegis-controller-backup.timer
systemctl list-timers aegis-controller-backup.timer
```

The wrapper stops the configured controller unit (including its remote
listeners), waits for the configured lease grace period, invokes the paired
backup CLI as the unprivileged AEGIS account, and restarts the controller in an
exit trap even if backup or off-host replication fails. The CLI rechecks that
the persisted controller lease has expired before and after the snapshot.

## Acceptance and recovery

- Confirm the timer ran and the JSON result reports
  `controller_state_included=true` and `replicated=true` when SFTP is
  configured.
- Confirm the remote destination contains the same encrypted archive and
  digest.
- Perform a periodic restore drill into an isolated directory/host. Verify the
  CA certificate, enrollment state, node registry, desired state, and
  scheduler state before declaring the recovery point usable.
- Node-local inboxes, runtime state, OCI images, and volume data are not part
  of the paired controller archive; use the separate node and storage recovery
  procedures.

The service runs as root only to stop/restart systemd. The backup CLI runs as
the configured unprivileged service account. Do not put passphrase contents in
the environment file; store only paths to owner-only secret files.
