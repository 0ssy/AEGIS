# Paired controller recovery sets

AEGIS can bind the independently encrypted PKI and controller-state archives
into one immutable recovery set. The outer ZIP contains only the encrypted
component payloads and a manifest with the creation time, byte lengths, and
SHA-256 digests. The outer manifest is not treated as an encryption boundary;
each component retains its own authenticated encryption and independent
restore validation.

## Python API

```python
from datetime import datetime, timezone
from control_plane.recovery_set import build_recovery_set, restore_recovery_set

recovery_set = build_recovery_set(
    encrypted_ca_backup,
    encrypted_controller_state_backup,
    created_at=datetime.now(timezone.utc),
)
restore_recovery_set(
    recovery_set,
    "/srv/aegis/recovery/2026-12-22",
    backup_passphrase=backup_passphrase,
    ca_passphrase=ca_passphrase,
)
```

The restore operation validates the exact archive manifest and both component
digests, restores the CA and controller stores into a private staging directory,
opens the restored CA with the supplied CA secret, checks the controller-state
payload, and publishes the containing directory with one same-filesystem rename.
An existing destination is never overwritten. A failed component restore removes
the staging directory and does not publish a partial recovery set.

## Consistency requirement

The component archives must be created during one maintenance window in which
new deployments, reconciliation, node enrollment/revocation, and fleet
mutations are paused. Their underlying stores do not share one cross-database
transaction. Pairing the files and recording a common timestamp does not itself
make independently captured stores transactionally consistent.

A scheduler integration must hold the deployment's global quiescence barrier
across creation and verification of both components, then replicate the
completed recovery-set file and verify its remote SHA-256 before pruning local
history. Until the runtime provides that barrier, use the paired API only while
the operator has paused the listed mutators. A periodic isolated restore drill
is still required.
