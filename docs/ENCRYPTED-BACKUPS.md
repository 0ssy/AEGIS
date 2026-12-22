# Encrypted AEGIS snapshots, backups, and key rotation

## Security model

The optional backup encryption layer uses AES-256-GCM through the
`cryptography` package. Encryption is streamed in bounded chunks; plaintext
archives are not loaded into memory. The authenticated header includes the
format version and key identifier. The GCM authentication tag protects both
header metadata and ciphertext.

Snapshot and backup records store the encryption key identifier, ciphertext
byte size, and ciphertext SHA-256. Snapshot tar archives and portable backup
archives are encrypted at rest whenever the storage keyring is configured.
The checksum detects transfer/storage corruption; GCM authentication detects
tampering and wrong keys. Neither checksum nor key ID is a substitute for the
authentication tag.

Keys are supplied by the operator at provider construction time. AEGIS does
not generate, persist, print, or export the secret key bytes. Use a secret
manager or protected host secret file with strict access control; never commit
keys to the repository or put them in logs. The keyring must contain every
key needed to decrypt retained snapshots and backups. The active key
ID must name one of those keys.

## Enable encryption

```python
from control_plane.storage import LocalFilesystemVolumeProvider

provider = LocalFilesystemVolumeProvider(
    root_dir="/var/lib/aegis/storage",
    node_id="node-a",
    backup_keyring={
        "backup-2026-12": bytes.fromhex("REPLACE_WITH_64_HEX_CHARACTERS"),
    },
    active_backup_key_id="backup-2026-12",
)
```

Supply exactly 32 bytes per key and a safe 1–64 character key ID. New
snapshots and backups are encrypted automatically when a keyring is
configured. The default configuration remains backward-compatible and writes
plaintext archives. When encryption is enabled, plaintext backup imports and
plaintext snapshot restores are rejected. Encrypted snapshot restore, backup
import, and backup restore require the matching key in the keyring.

Both runtime compositions accept the same operator-managed key material:
`LocalControlPlaneRuntime(..., storage_keyring=..., active_storage_key_id=...)`
and `RemoteNodeAgentRuntime(..., storage_keyring=...,
active_storage_key_id=...)`. Do not configure these options together with an
already-injected `volume_provider`; configure the provider itself instead.

## Rotate snapshot keys

Snapshots use the same keyring but have their own durable rotation journal.
After adding the new key to the keyring, call:

```python
rotated_snapshots = provider.rotate_snapshot_encryption_key(
    "backup-2027-01",
    bytes.fromhex("REPLACE_WITH_64_HEX_CHARACTERS"),
)
```

This encrypts legacy plaintext snapshots and re-encrypts retained encrypted
snapshots. Recovery completes a journaled replacement before snapshot
operations are served. Backup and snapshot rotation are separate operations;
rotate both before retiring an old key. Legacy plaintext snapshots are not
silently restored by a provider configured for encryption.

## Rotate a key

Add the new key to the configured keyring and call:

```python
rotated_count = provider.rotate_backup_encryption_key(
    "backup-2027-01",
    bytes.fromhex("REPLACE_WITH_64_HEX_CHARACTERS"),
)
```

The operation re-encrypts all retained backups and makes the new key active
for future backups and snapshots in this provider process. Keep old keys
available until every retained snapshot and backup encrypted with them has
been successfully rotated and independently verified. Update
`active_storage_key_id` in the runtime's protected configuration to the new
key ID before the next restart; retain the old keys until both rotation
operations have completed. The provider
uses a durable per-backup journal: on restart, an interrupted rotation is
completed before backup operations are served. The journal records only
temporary paths, key IDs, sizes, and hashes—not secret key bytes.

Rotation is serialized under the provider lock. Ensure sufficient free disk
space for a temporary plaintext archive and a new encrypted archive while
each backup is being rotated. Restrict filesystem access to the backup,
imports, and storage directories because the temporary decrypted archive
exists on disk during the operation and is removed on completion.

## Integrity and recovery

- Encrypted imports verify the caller-supplied SHA-256 before decryption and
  verify the GCM authentication tag before accepting the archive.
- Restore decrypts to a private temporary file, authenticates the complete
  ciphertext, then passes the plaintext archive through the existing safe
  tar extraction and manifest validation path.
- Authentication failure, missing keys, malformed headers, or ciphertext
  tampering fail closed; partial plaintext output is deleted.
- Backups are never silently downgraded to plaintext when encryption is
  enabled.
- Existing plaintext snapshots and backups can be migrated by configuring the
  keyring and invoking their respective rotation methods. Snapshot rotation
  also rejects a reused key ID when the supplied key material differs.

## Tests

```powershell
python -m unittest tests.test_backup_encryption -v
python -m unittest discover -v
```

The automated tests cover encryption/decryption, authentication failure,
missing keys, maximum plaintext size, encrypted snapshot and backup creation,
snapshot and backup restore, cross-node import/restore, plaintext downgrade
rejection, key rotation, interrupted-rotation recovery, and keyring injection
into both local and remote runtime compositions.

Live volume files are not transparently encrypted by the archive
encryption layer. They require host-level disk encryption or a separately
configured encrypted filesystem. AEGIS can enforce a verified direct-LUKS
storage root with `require_encrypted_storage=True`; see
[Live volume encryption enforcement](LIVE-VOLUME-ENCRYPTION.md). Do not
describe snapshot/backup encryption as live-volume encryption.
