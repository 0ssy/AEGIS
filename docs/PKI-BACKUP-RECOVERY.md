# AEGIS Controller Security-State Backup and Recovery

## Scope

The local CA stores four pieces of security-critical state:

- `ca-key.pem`: encrypted ECDSA CA private key.
- `ca-cert.pem`: self-signed CA certificate.
- `revocations.sqlite`: durable certificate revocation records.
- `ca-crl.pem`: signed certificate revocation list.

Losing or inconsistently restoring these files can break node/controller identity validation. Copying the directory while the CA is active is not a supported backup procedure.

The controller also stores one-time bootstrap-token hashes and consumption
state in the separate `NodeEnrollmentService` SQLite database. A CA-only
(version 1) backup does not contain that database. When `--enrollment-db` is
provided, AEGIS creates a version 2 controller backup that includes both CA
state and enrollment-token state in the same authenticated encrypted archive.
The scheduler takes the enrollment lock before the CA lock, matching the lock
order used by enrollment and certificate rotation, and uses SQLite's online
backup API for both databases.

## Create an encrypted backup

Use a separate, high-entropy backup passphrase (at least 16 bytes). Do not reuse the CA private-key passphrase. Keep the backup passphrase in an independently protected operator secret store.

```python
from pathlib import Path
from control_plane.pki import NodeCertificateAuthority, NodeEnrollmentService
from control_plane.pki_backup import create_ca_backup

authority = NodeCertificateAuthority(
    "./state/pki",
    passphrase=bytes.fromhex("<CA_PASSPHRASE_HEX>"),
)
enrollment = NodeEnrollmentService(
    fleet=None,
    authority=authority,
    database_path="./state/enrollment.sqlite",
)
try:
    encrypted_backup = create_ca_backup(
        authority,
        passphrase=bytes.fromhex("<BACKUP_PASSPHRASE_HEX>"),
        enrollment_service=enrollment,
    )
    Path("./protected-backups/aegis-controller.backup").write_bytes(encrypted_backup)
finally:
    enrollment.close()
    authority.close()
```

The helper takes the enrollment lock (when configured) and then the CA lock, matching the lock order used by enrollment and rotation. It uses SQLite's online backup API to capture consistent revocation and enrollment-token database snapshots. It packages the four CA files and, when configured, the enrollment database as a version 2 archive. Both formats are encrypted with AES-256-GCM. The encryption key is derived with PBKDF2-HMAC-SHA256 (600,000 iterations), a random 16-byte salt, and a random 12-byte nonce. The authenticated header is included as associated data.

Store the resulting backup off-host. The backup file contains no plaintext PEM or SQLite records.

## Restore

Restore only into a new destination directory. The operation refuses to overwrite an existing path.

```python
from pathlib import Path
from control_plane.pki_backup import restore_ca_backup

restored_path = restore_ca_backup(
    Path("./protected-backups/aegis-ca.backup").read_bytes(),
    "./state/pki-restored",
    backup_passphrase=bytes.fromhex("<BACKUP_PASSPHRASE_HEX>"),
    ca_passphrase=bytes.fromhex("<CA_PASSPHRASE_HEX>"),
)
print(restored_path)
```

Before publishing the restored directory, AEGIS:

1. Authenticates and decrypts the backup.
2. Requires the exact versioned archive manifest: four CA entries for version 1, or those four plus `enrollment.sqlite` for version 2; rejects duplicate, path-bearing, symlink, and unsupported entries.
3. Enforces a 64 MiB expanded archive limit.
4. Checks SQLite integrity and the revocation table schema; version 2 also validates the enrollment-token table schema and records.
5. Loads the encrypted CA key with the CA passphrase and validates the CA certificate/key pair.
6. Regenerates the CRL from durable revocation records and verifies its signature.
7. Atomically renames the staged directory into the previously absent destination.

The CA key, revocation database, and version 2 enrollment database are restored with owner-only permissions (0600); the directory is 0700. A version 2 restore places `enrollment.sqlite` inside the restored CA directory; configure `NodeEnrollmentService.database_path` to that file before restarting the controller.

## Private path permissions on Windows and POSIX

Sensitive local files use the shared `control_plane.file_security.secure_private_path` helper. On POSIX it applies mode `0600` to private files and `0700` to private directories. On Windows it discovers the current account SID with `whoami.exe`, removes inherited and broad/system-wide grants with `icacls.exe`, and grants full control to that SID. Directory grants inherit to files and subdirectories. A failed ACL command raises an error and stops the operation.

Restore staging directories are private before archive entries are written. The CA key and both SQLite databases are hardened before their bytes are written; the final restore directory is hardened before publication completes. Scheduled backups, temporary off-host downloads, published backup files, lock files, and Docker secret environment files use the same helper. Atomic rename and digest verification remain in place. The documented POSIX mode bits do not describe Windows security; verify Windows ACLs with `icacls.exe <path>` or the platform-aware test assertions in `tests/private_path_assertions.py`.

Windows deployments need `whoami.exe` and `icacls.exe` available under `%WINDIR%\System32`, and the task account must have permission to change ACLs on the selected state, secret, and backup paths. Windows does not provide POSIX symlink creation to an unprivileged process by default; symlink-only tests are skipped when Developer Mode or elevation is unavailable. The application does not silently continue when a required ACL operation fails.

Run the focused Windows checks from the repository root:

```powershell
python -m unittest -v `
  tests.test_pki_backup `
  tests.test_remote_gateway `
  tests.test_controller_security_backup `
  tests.test_node_agent `
  tests.test_offhost_recovery_fetch `
  tests.test_pki_backup_service

python -m unittest discover -s tests -v 2>&1 |
    Tee-Object -FilePath .\full-suite-windows-final.txt
```

## Scheduled and off-host backups

The automated service is implemented in `control_plane.pki_backup_service`. For full controller recovery, configure the active `NodeEnrollmentService` database path with `--enrollment-db`; the CLI JSON output reports `enrollment_database_included` so CA-only backups are distinguishable.
Each run:

1. When `--enrollment-db` is configured, takes a lock-coordinated snapshot of CA and bootstrap-token databases using SQLite's online backup API; otherwise it explicitly produces a CA-only version 1 backup.
2. Encrypts the archive and restores it into a temporary, isolated directory.
3. Validates the restored CA certificate/key and revocation state before publishing a local backup.
4. Writes the backup atomically with owner-only permissions and verifies its SHA-256 after writing.
5. Optionally uploads it over OpenSSH SFTP and compares the remote `sha256sum` with the local digest.
6. Prunes old local backups only after local verification and any configured off-host replication have succeeded.

A failed SFTP transfer leaves the verified local backup in place and does not prune previous backups. A process lock prevents overlapping scheduled runs. The default retention is 30 local backups.

### Linux systemd timer

Install the service and timer files from `deploy/systemd/`. Create two independent passphrase files outside the CA and backup directories, owned by the service account and mode `0600`:

- `/etc/aegis/secrets/ca-passphrase`
- `/etc/aegis/secrets/backup-passphrase`

Then install and enable:

```sh
sudo install -m 0644 deploy/systemd/aegis-pki-backup.service /etc/systemd/system/
sudo install -m 0644 deploy/systemd/aegis-pki-backup.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now aegis-pki-backup.timer
systemctl list-timers aegis-pki-backup.timer
sudo systemctl start aegis-pki-backup.service
sudo journalctl -u aegis-pki-backup.service --since today
```

The unit uses systemd credentials, a restricted filesystem view, a dedicated service account, and a private temporary directory. Create `/var/lib/aegis/enrollment` before enabling the timer, make it writable only by the `aegis` account, and point the running `NodeEnrollmentService` at `/var/lib/aegis/enrollment/enrollment.sqlite`. If SFTP is required, add the five `--sftp-*` arguments to a systemd drop-in and expose the SSH identity and known-hosts files read-only to the service account.

### Windows Scheduled Task

Run PowerShell as the task account (elevated if required) from the repository root:

```powershell
.\scripts\register-aegis-pki-backup-task.ps1 `
  -RepoRoot "C:\AEGIS" `
  -PythonExecutable "C:\Python313\python.exe" `
  -PkiDirectory "C:\ProgramData\AEGIS\pki" `
  -BackupDirectory "D:\AEGIS-Backups\pki" `
  -CaPassphraseFile "C:\ProgramData\AEGIS\secrets\ca.pass" `
  -BackupPassphraseFile "C:\ProgramData\AEGIS\secrets\backup.pass"
  -EnrollmentDatabasePath "C:\ProgramData\AEGIS\enrollment.sqlite"
```

Create a dedicated enrollment directory and place the database there. The script registers a daily task, ignores overlapping instances, and restricts the secret-file, enrollment database/directory, and backup-directory ACLs to the task identity and SYSTEM. The enrollment directory must remain writable by the task identity so SQLite can create its journal/WAL sidecar files. Keep the SSH private key and `known_hosts` under similarly restricted ACLs if SFTP is enabled. The task runs as the current account using S4U; it uses key-based SSH authentication rather than an interactive password prompt.

### Paired PKI and controller-state recovery set

For a full controller recovery point, stop the AEGIS controller service and all
remote mTLS listeners before running the backup command. The CLI checks that
the persisted controller lease is absent or expired both before and after the
paired snapshot. It also requires an explicit stop confirmation; that flag is
an operator assertion, not a process supervisor.

Linux example (adjust the service name and paths to the installation):

```sh
sudo systemctl stop aegis.service
# Wait until the controller lease expires; the CLI will refuse a live lease.
python -m control_plane.pki_backup_cli backup-once \
  --pki-dir /var/lib/aegis/pki \
  --enrollment-db /var/lib/aegis/enrollment/enrollment.sqlite \
  --backup-dir /var/backups/aegis/controller \
  --ca-passphrase-file /etc/aegis/secrets/ca-passphrase \
  --backup-passphrase-file /etc/aegis/secrets/backup-passphrase \
  --node-registry /var/lib/aegis/nodes.json \
  --desired-state-db /var/lib/aegis/state.sqlite \
  --scheduler-db /var/lib/aegis/scheduler.sqlite \
  --controller-runtime-stopped
sudo systemctl start aegis.service
```

The result reports `controller_state_included: true` and writes one
`aegis-recovery-set-*.backup` file. That file contains the encrypted PKI
archive (including enrollment tokens when `--enrollment-db` is supplied) and
the encrypted fleet/desired-state/scheduler archive. The existing SFTP
replicator transfers and verifies the complete recovery-set file before local
retention pruning. Configure the same `--sftp-*` arguments as for CA backups.

The three controller store paths must refer to the existing `nodes.json`,
`state.sqlite`, and `scheduler.sqlite` files. The CLI refuses partial path
configuration, symlinks, missing files, store-path overlap, a missing stop
confirmation, or a still-live controller lease. Do not run it while the
controller or remote listeners are serving requests. After the backup finishes,
restart the service. For restore, use
`restore_recovery_set(...)` from
[paired recovery-set documentation](PAIRED-RECOVERY-SETS.md); restore publishes
both PKI and controller state under one new directory.

### Scheduled paired recovery sets

For unattended full-controller backups, use the paired service rather than the
older CA-only timer. The paired runner records whether the controller service
was active, stops it before snapshotting, waits for the durable controller
lease to expire, creates and restore-verifies the paired recovery set, performs
configured SFTP replication, and restarts the service in a finally path.
If the service was already stopped, the runner leaves it stopped.

#### Linux systemd

Install the paired unit and timer, then disable the older CA-only timer to
avoid redundant backup jobs:

```sh
sudo install -m 0644 deploy/systemd/aegis-paired-backup.service /etc/systemd/system/
sudo install -m 0644 deploy/systemd/aegis-paired-backup.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl disable --now aegis-pki-backup.timer
sudo systemctl enable --now aegis-paired-backup.timer
systemctl list-timers aegis-paired-backup.timer
sudo systemctl start aegis-paired-backup.service
sudo journalctl -u aegis-paired-backup.service --since today
```

The unit runs as root because it must stop and restart the controller service.
It uses systemd credentials for both passphrases and filesystem restrictions
for the AEGIS state and backup directories. Review and adjust the service name,
paths, SSH options, and ReadWritePaths to match the host. The wrapper waits
up to 300 seconds for the old controller lease to expire and fails closed if
it remains live. A failed backup still attempts to restore the service to its
previous running state.

To enable off-host replication, create /etc/aegis/paired-backup.env with all
five values below, set the file owner to root and mode 0600, and populate the
known_hosts entry only after verifying the remote host fingerprint through an
independent trusted channel:

```sh
AEGIS_SFTP_HOST=backup.example.net
AEGIS_SFTP_USER=aegis-backup
AEGIS_SFTP_DIR=/srv/aegis-backups
AEGIS_SFTP_IDENTITY_FILE=/etc/aegis/ssh/backup_ed25519
AEGIS_SFTP_KNOWN_HOSTS_FILE=/etc/aegis/ssh/known_hosts
```

If the environment file is absent or all five values are empty, the timer
creates a local-only paired backup. Do not treat that as off-host protection;
configure SFTP and run a restore drill against the remote copy.

#### Windows Scheduled Task

Register or update the task with all three controller stores. Run PowerShell
elevated under the account that will own the task:

```powershell
.\scripts\register-aegis-pki-backup-task.ps1 `
  -RepoRoot "C:\AEGIS" `
  -PythonExecutable "C:\Python313\python.exe" `
  -PkiDirectory "C:\ProgramData\AEGIS\pki" `
  -BackupDirectory "D:\AEGIS-Backups\controller" `
  -CaPassphraseFile "C:\ProgramData\AEGIS\secrets\ca.pass" `
  -BackupPassphraseFile "C:\ProgramData\AEGIS\secrets\backup.pass" `
  -EnrollmentDatabasePath "C:\ProgramData\AEGIS\enrollment.sqlite" `
  -NodeRegistryPath "C:\ProgramData\AEGIS\nodes.json" `
  -DesiredStateDatabasePath "C:\ProgramData\AEGIS\state.sqlite" `
  -SchedulerDatabasePath "C:\ProgramData\AEGIS\scheduler.sqlite" `
  -ControllerServiceName "AEGIS"
```

The task must run with highest privileges and the task identity must be allowed
to stop/start the named Windows service and access the controller stores. The
runner leaves a service that was already stopped in the stopped state. If any
controller-store path is supplied, all three are required and the paired
workflow is selected; without them, the registration script retains its
legacy CA-only mode.

### Optional OpenSSH SFTP replication

Pass all five options to `backup-once` (or configure them in the scheduler):

```sh
python -m control_plane.pki_backup_cli backup-once \
  --pki-dir /var/lib/aegis/pki \
  --enrollment-db /var/lib/aegis/enrollment/enrollment.sqlite \
  --backup-dir /var/backups/aegis/pki \
  --ca-passphrase-file /etc/aegis/secrets/ca-passphrase \
  --backup-passphrase-file /etc/aegis/secrets/backup-passphrase \
  --sftp-host backup.example.net \
  --sftp-user aegis-backup \
  --sftp-dir /srv/aegis-backups \
  --sftp-identity-file /etc/aegis/ssh/backup_ed25519 \
  --sftp-known-hosts-file /etc/aegis/ssh/known_hosts
```

The remote directory must already exist and the remote account must have permission to write there and run `sha256sum`. Host-key checking is mandatory; populate `known_hosts` using a fingerprint verified through an independent trusted channel. The remote host must be a separate failure domain, not another directory on the CA host.

CLI exit codes: `0` means local verification and configured replication succeeded; `2` means configuration or local backup/verification failed; `3` means the local encrypted backup was written and verified but off-host replication failed. In the latter case, the CLI prints the local backup path to stderr and retains it.

## Recovery validation

Run:

```powershell
python -m unittest tests.test_pki_backup tests.test_pki_backup_service tests.test_pki_backup_cli -v
python -m unittest discover -v
```

The focused tests cover round-trip restoration, preservation of revoked serials, wrong backup passphrase, ciphertext tampering, refusal to overwrite, symbolic-link destination rejection, invalid CA passphrase, and short passphrases.

## Operational limitations

- Version 1 backups are CA-only. Version 2 includes the bootstrap-token database only when the active database is explicitly supplied through `--enrollment-db`; verify the CLI's `enrollment_database_included` result before treating a backup as a controller-security-state backup.
- A paired recovery set includes the fleet registry, desired-state database, and scheduler database, but not node-local command inboxes, running container state, OCI images, or persistent-volume data. Those require their own node and storage recovery procedures.
- Operators must protect and retain both passphrases independently. A lost CA passphrase or backup passphrase cannot be recovered by AEGIS. On Windows, restrict the secret files and enrollment directory with NTFS ACLs to the task identity and SYSTEM.
- Restore creates a separate CA directory and places the version 2 enrollment database at `enrollment.sqlite` within it; point `NodeEnrollmentService.database_path` to that restored file before restarting the controller. Restore does not replace a running control-plane CA, reload TLS listeners, or distribute a new trust root to nodes.
- CA key rotation and multi-CA migration remain separate release gates. Full node/volume recovery and automated isolated off-host restore drills remain operational acceptance gates.
- Backups should be periodically restored in an isolated environment, including an off-host restore drill. A successful backup write alone is not proof of recoverability.
