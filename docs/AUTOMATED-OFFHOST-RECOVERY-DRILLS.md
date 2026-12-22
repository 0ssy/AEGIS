# Automated off-host recovery drills

The daily `aegis-paired-backup.timer` creates a paired encrypted recovery set
and copies it to the configured SFTP destination. The monthly
`aegis-offhost-recovery-drill.timer` independently fetches the newest paired
set from that destination, verifies its remote and downloaded SHA-256 digests,
restores it into an isolated temporary directory, opens the CA key, validates
the node registry and controller SQLite schemas, and writes a secret-free JSON
report.

## Install

Install the project and the following units on the controller host:

- `deploy/systemd/aegis-offhost-recovery-drill.service`
- `deploy/systemd/aegis-offhost-recovery-drill.timer`

The existing `/etc/aegis/paired-backup.env` must define
`AEGIS_SFTP_HOST`, `AEGIS_SFTP_USER`, `AEGIS_SFTP_DIR`,
`AEGIS_SFTP_IDENTITY_FILE`, and `AEGIS_SFTP_KNOWN_HOSTS_FILE`. Optional
`AEGIS_SFTP_PORT` defaults to 22. The identity and known-hosts files must be
root-owned, readable by the service, and the private key must have mode 0600.
The remote account needs read access to the backup directory and permission to
run `find` and `sha256sum`; SSH host-key checking is strict and cannot be
disabled. Both passphrase files are loaded as systemd credentials, never passed
as command-line values.

Create the report/work directory and enable the timer:

```sh
install -d -o root -g root -m 0700 /var/lib/aegis/recovery-drills
systemctl daemon-reload
systemctl enable --now aegis-offhost-recovery-drill.timer
systemctl start aegis-offhost-recovery-drill.service
systemctl status aegis-offhost-recovery-drill.service
cat /var/lib/aegis/recovery-drills/latest.json
```

The service is read-only with respect to AEGIS's active PKI, node registry,
desired-state database, scheduler database, and running controller. The fetched
archive is held in a private temporary directory and deleted after the drill.
The report records the remote reference, host identity, archive digest and
size, drill timestamp, and component-level results; it never contains secrets.

A successful monthly drill proves the newest off-host archive can be fetched
and its paired controller/PKI contents can be restored and reopened. It does
not prove recovery of node-local persistent volumes, container images, running
workloads, external dependencies, or a full production-site failover. Those
remain separate acceptance gates and require participating hosts.
