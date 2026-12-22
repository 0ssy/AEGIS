# Controller state backup v1

The PKI backup and controller state backup are separate encrypted artifacts.
The controller state backup contains three durable control-plane stores:

- `nodes.json`: persistent node identities, capabilities, trust state, and
  last-known health/heartbeat evidence.
- `desired-state.sqlite`: desired and observed resource state, scope
  revisions, durable command outbox, acknowledgements, and controller-side
  heartbeat records.
- `scheduler.sqlite`: controller lease and epoch, workload leases, and
  dispatch records.

## Create a backup

Use the Python API with the live stores already opened by the controller:

~~~python
from pathlib import Path
from control_plane.controller_state_backup import create_controller_state_backup

archive = create_controller_state_backup(
    fleet.placement_registry,
    state_repository,
    scheduler_store,
    passphrase=backup_passphrase,
)
Path("controller-state.aegis").write_bytes(archive)
~~~

The backup passphrase must contain at least 16 bytes and should be provided by
the deployment's secret manager or protected operator environment. The archive
uses PBKDF2-HMAC-SHA256 key derivation and AES-256-GCM authenticated encryption.
The archive is bounded to 256 MiB.

The snapshot acquires locks in the fixed order fleet registry,
desired-state repository, then durable scheduler. SQLite online backups are
used for both databases. The fleet registry is serialized from its locked
in-memory snapshot, which is published only after its atomic file write
succeeds.

These stores do not participate in one cross-database transaction. The locks
make each individual snapshot coherent and prevent lock inversion; they do not
by themselves align writes that span stores. **Before calling the backup API,
the operator must pause new deployments, reconciliation cycles, and fleet
mutations**, then resume them after the archive is written. Without that
quiescence, the archive is structurally valid but may capture adjacent
cross-store operations at different points in time.

## Restore

Restore never overwrites an existing directory:

~~~python
from control_plane.controller_state_backup import restore_controller_state_backup

restore_controller_state_backup(
    Path("controller-state.aegis").read_bytes(),
    "/srv/aegis/recovery/controller-state",
    passphrase=backup_passphrase,
)
~~~

Before publishing the restored directory, AEGIS validates the archive manifest,
the node registry schema and records, SQLite integrity for both databases, and
the required tables. Files are owner-only on POSIX systems and the directory is
owner-only. After restore, configure the controller to open:

- `nodes.json` through `NodeStateStore` / `NodeFleet`
- `desired-state.sqlite` through `SQLiteStateRepository`
- `scheduler.sqlite` through `DurableSchedulerStore`

Do not start the controller until all three restored paths are configured
together. The controller lease and epoch are restored as recorded; operators
must explicitly verify lease expiry and fencing policy before resuming command
dispatch. An expired lease must be reacquired under the scheduler's normal
fencing rules, not bypassed.

## Scope and limitations

This backup does not include:

- CA keys, certificates, CRLs, revocation state, or bootstrap tokens; use the
  separate encrypted PKI backup and restore workflow for those.
- Node-local command inboxes and private node runtime data.
- OCI images, build contexts, container writable layers, persistent volumes,
  snapshots, or volume backup archives. Use the storage backup/replication
  workflow for workload data and artifacts.
- External secret-manager contents, network-provider state, or live host
  configuration.

A complete disaster-recovery drill must restore both the PKI archive and this
controller-state archive into an isolated controller, validate trusted-node
identity and controller fencing, reconcile desired state, and verify that
stale/replayed commands remain rejected. A successful backup write is not a
substitute for a periodic off-host restore drill.
