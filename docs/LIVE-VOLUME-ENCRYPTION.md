# Live volume encryption enforcement

## Security model

Live volume files are protected by the host filesystem or block-device
encryption layer. AEGIS does not format, unlock, or manage the host's LUKS
device. The operator must unlock the encrypted device before starting the
control-plane or remote-node runtime.

The built-in `LinuxLUKSEncryptionVerifier` checks both the configured
storage root and the live `volumes` directory. Each path must resolve through
`findmnt` to a direct `/dev/mapper/<name>` device and
`cryptsetup status <name>` must report an active LUKS1 or LUKS2 mapping.
This prevents a nested unencrypted mount at the live-volume directory from
silently bypassing encryption. When enforcement is enabled, provider startup
fails closed if either check does not pass. Every volume record created under a verified encrypted root records
`at_rest_encryption_enforced=true`.

This protects live volume files at rest on the encrypted block device. It does
not protect data from a privileged process while the device is unlocked, and
it does not replace filesystem permissions, workload isolation, or encrypted
snapshot/backup archives.

## Enable enforcement

First configure LUKS and the host's boot-time unlock process outside AEGIS.
Mount the unlocked mapper at the storage filesystem, then configure the
runtime:

```python
from control_plane.local_runtime import LocalControlPlaneRuntime
from control_plane.volume_encryption import LinuxLUKSEncryptionVerifier

runtime = LocalControlPlaneRuntime(
    data_dir="/var/lib/aegis/control-plane",
    node_id="node-a",
    build_roots=("/srv/aegis/builds",),
    api_token="LOAD_FROM_A_SECRET_STORE",
    require_encrypted_storage=True,
    encryption_verifier=LinuxLUKSEncryptionVerifier(),
)
```

Use the same options with `RemoteNodeAgentRuntime` on each remote node.
Existing encrypted storage databases retain their enforcement marker; they
cannot be reopened without a verifier that successfully validates the
underlying storage root. If the storage root is not encrypted, provider
initialization is rejected before workloads can use it.

You may supply another verifier implementing `verify(path) -> bool` for a
different host encryption system. The built-in verifier intentionally supports
direct LUKS mapper sources only; LVM-on-LUKS layouts and cloud-provider-managed
encrypted disks require an operator-supplied verifier that validates the
actual encryption state rather than trusting a mount label.

## Verify a host

Run the included verification command on the node after the encrypted mapper
is unlocked:

```powershell
python scripts/verify_luks_storage.py --storage-root /var/lib/aegis/storage
```

The command exits nonzero unless the storage root is on an active LUKS mapper.
CI tests the verifier against positive, plaintext, inactive, and non-LUKS
responses. CI cannot prove that a production node's actual block device is
encrypted; that remains an operator acceptance check.

## Operational boundaries

- Do not start AEGIS before the LUKS mapper is unlocked and mounted.
- Keep LUKS recovery material outside the AEGIS storage root and maintain
  independent recovery copies.
- Do not move an existing plaintext storage root onto a different filesystem
  without a controlled data migration and integrity verification.
- Snapshot and portable-backup archives retain their independent AES-256-GCM
  encryption. Host-level LUKS encryption is not a substitute for authenticated
  backup encryption during transfer or off-host retention.
- This verifier does not perform key rotation or device formatting. Those
  remain host-level operational responsibilities.
