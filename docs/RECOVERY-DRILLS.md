# AEGIS paired-recovery restore drills

A successful scheduled backup is not proof that an operator can recover from
it. Run a restore drill against the latest off-host recovery-set copy on a
separate recovery host or isolated environment.

## Command

```powershell
python -m scripts.verify_recovery_set \
  --backup "D:\\AEGIS-Recovery\\aegis-recovery-set-latest.backup" \
  --ca-passphrase-file "D:\\AEGIS-Secrets\\ca.pass" \
  --backup-passphrase-file "D:\\AEGIS-Secrets\\backup.pass"
```

On Linux, use the equivalent mounted backup and secret paths. Both secret
files must be separate, contain at least 16 bytes, and have mode 0600.
Never put secrets on the command line.

The drill restores the paired CA and controller-state archives into a private
temporary directory, reopens the CA private key, validates the node registry,
and checks SQLite integrity and required schemas for desired state and the
durable scheduler. It reports row counts and removes the temporary restore
when the command exits. It never writes into the active AEGIS data directory.

## Operational cadence

- Run after every backup-format, schema, encryption-key, or restore-code change.
- Run monthly against a copy fetched from the off-host destination.
- Run after changing SFTP credentials, host keys, remote retention, or backup
  scheduling.
- Retain the JSON report with the backup's SHA-256 digest, timestamp, host
  identity, and operator/change record. Do not include secrets in the report.
- A drill is successful only when the source file is the actual off-host copy,
  not merely the local file used by the backup job.

This command verifies restore mechanics and component integrity. It does not
prove that remote nodes, OCI images, node-local inboxes, running containers,
persistent volumes, or external dependencies have been recovered. Those remain
separate recovery procedures and host acceptance gates.
