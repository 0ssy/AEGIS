# AEGIS CA Backup and Recovery

## Scope

The local CA stores four pieces of security-critical state:

- `ca-key.pem`: encrypted ECDSA CA private key.
- `ca-cert.pem`: self-signed CA certificate.
- `revocations.sqlite`: durable certificate revocation records.
- `ca-crl.pem`: signed certificate revocation list.

Losing or inconsistently restoring these files can break node/controller identity validation. Copying the directory while the CA is active is not a supported backup procedure.

## Create an encrypted backup

Use a separate, high-entropy backup passphrase (at least 16 bytes). Do not reuse the CA private-key passphrase. Keep the backup passphrase in an independently protected operator secret store.

```python
from pathlib import Path
from control_plane.pki import NodeCertificateAuthority
from control_plane.pki_backup import create_ca_backup

authority = NodeCertificateAuthority(
    "./state/pki",
    passphrase=bytes.fromhex("<CA_PASSPHRASE_HEX>"),
)
try:
    encrypted_backup = create_ca_backup(
        authority,
        passphrase=bytes.fromhex("<BACKUP_PASSPHRASE_HEX>"),
    )
    Path("./protected-backups/aegis-ca.backup").write_bytes(encrypted_backup)
finally:
    authority.close()
```

The helper takes the CA lock and uses SQLite's online backup API to capture a consistent revocation database snapshot. It packages only the four expected files and encrypts the archive with AES-256-GCM. The encryption key is derived with PBKDF2-HMAC-SHA256 (600,000 iterations), a random 16-byte salt, and a random 12-byte nonce. The authenticated header is included as associated data.

Store the resulting backup off-host. The backup file contains no plaintext PEM or SQLite records.

## Restore

Restore only into a new destination directory. The operation refuses to overwrite an existing path.

```python
from pathlib import Path\nfrom control_plane.pki_backup import restore_ca_backup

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
2. Requires exactly the four expected archive entries; rejects duplicate, path-bearing, symlink, and unsupported entries.
3. Enforces a 64 MiB expanded archive limit.
4. Checks SQLite integrity and the revocation table schema.
5. Loads the encrypted CA key with the CA passphrase and validates the CA certificate/key pair.
6. Regenerates the CRL from durable revocation records and verifies its signature.
7. Atomically renames the staged directory into the previously absent destination.

The CA key and revocation database are restored with owner-only permissions (0600); the directory is 0700.

## Recovery validation

Run:

```powershell
python -m unittest tests.test_pki_backup -v
python -m unittest discover -v
```

The focused tests cover round-trip restoration, preservation of revoked serials, wrong backup passphrase, ciphertext tampering, refusal to overwrite, symbolic-link destination rejection, invalid CA passphrase, and short passphrases.

## Operational limitations

- This is an encrypted backup/restore primitive, not a scheduled backup service.
- Operators must protect and retain both passphrases independently. A lost CA passphrase or backup passphrase cannot be recovered by AEGIS.
- Restore creates a separate CA directory; it does not replace a running control-plane CA, reload TLS listeners, or distribute a new trust root to nodes.
- CA key rotation, multi-CA migration, remote backup replication, and automated disaster-recovery orchestration remain separate release gates.
- Backups should be periodically restored in an isolated environment. A successful backup write alone is not proof of recoverability.
