# XFS hard quotas for AEGIS persistent volumes

## Supported backend and fail-closed contract

The default `LocalFilesystemVolumeProvider` capacity reservation is an admission
check, not a hard write limit. To enforce kernel-level per-volume hard block and optional inode-count
limits, configure the optional `XFSProjectQuotaBackend`.

The backend requires:

- Linux with an XFS filesystem backing the configured storage root.
- The filesystem mounted with project quotas enabled (`prjquota` or `pquota`).
- `findmnt` and `xfs_quota` from the host's filesystem tools.
- Sufficient host privileges to assign project IDs and change XFS quotas.

The provider performs filesystem preflight before opening its storage database.
It refuses to start with this backend if the filesystem is not XFS or project
quota enforcement is not enabled. It does not silently fall back to directory
size checks.

## Configure

```python
from control_plane.storage import LocalFilesystemVolumeProvider
from control_plane.xfs_quota import XFSProjectQuotaBackend

quota_backend = XFSProjectQuotaBackend()
provider = LocalFilesystemVolumeProvider(
    root_dir="/var/lib/aegis/storage",
    node_id="node-a",
    quota_backend=quota_backend,
)
volume = provider.provision(
    scope="project-a",
    volume_id="database",
    capacity_bytes=2 * 1024 * 1024 * 1024,
)
assert volume.quota_enforced

# Optional hard inode-count quota (requires the same XFS backend).
inode_limited = provider.provision(
    scope="project-a",
    volume_id="small-files",
    capacity_bytes=2 * 1024 * 1024 * 1024,
    inode_limit=200_000,
)
assert inode_limited.inode_quota_enforced
assert inode_limited.inode_limit == 200_000
```

The provider allocates a unique project ID in its SQLite metadata and applies
an XFS project-tree hard block limit and, when requested, a hard inode-count
limit to the volume directory. It verifies the project tree and each reported
hard limit before the volume is made available. The volume record exposes
`inode_limit` and `inode_quota_enforced` separately from byte quota status.
Quota verification is repeated when the provider accesses a volume.

XFS block limits are configured in KiB. A requested byte limit is rounded down
to the previous whole KiB so the enforced limit never exceeds the requested
capacity. The XFS backend requires a minimum capacity of 1024 bytes.

## Lifecycle behavior

- Provisioning applies the kernel project ID and hard block limit and optional
  hard inode-count limit before committing the volume record.
- A quota setup or verification failure rolls back the metadata transaction
  and removes the staged volume directory.
- Attach, inspect, snapshots, backups, and other operations fail closed if
  the project ID or hard limit cannot be verified.
- Delete clears the XFS project assignment and both hard limits before
  removing the volume directory.
- Existing admission-only volumes have no project ID. Enabling the XFS backend
  against a storage database containing those volumes refuses access to them;
  migrate their data through the documented backup/import workflow into newly
  provisioned quota-backed volumes.
- The quota applies to blocks in the volume tree, including writes made by
  containers through Docker bind mounts. It is enforced by XFS, not by periodic
  AEGIS size polling.

## Validation

Run the unit and integration tests:

```powershell
python -m unittest tests.test_xfs_project_quota -v
python -m unittest discover -v
```

On an actual Linux XFS host, run the live kernel-enforcement acceptance test as
root:

```bash
sudo bash scripts/verify_xfs_project_quotas.sh /var/lib/aegis
```

The script creates a temporary quota-backed volume, writes beyond its hard
block limit, then creates files beyond its hard inode-count limit. Both tests
require the kernel to return `EDQUOT`. A successful fake-runner test is not a
substitute for this live filesystem acceptance test.

## Explicit limitations

- This backend supports XFS project block and inode quotas only. Other
  filesystems are rejected; ext4 project quotas and platform-specific quota
  adapters are not implemented.
- An `inode_limit` request is rejected unless the provider has this kernel
  quota backend configured. The default provider remains admission-only.
- This does not encrypt volume contents or backups and does not provide key
  rotation. Those remain separate D-workstream gates.
- Remote controller-managed volume operations, replication, automatic
  failover, and application-consistent snapshots remain separate gates.
