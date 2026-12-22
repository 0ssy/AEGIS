# Persistent volumes, snapshots, and portable backups

AEGIS persistent volumes are project-scoped, node-affine directories managed by
a node-local provider. They are separate from the container writable layer and
survive workload replacement and control-plane restarts.

## Storage model and guarantees

- A volume is identified by `(scope, volume_id)` and belongs to one node.
- The current provider is `LocalFilesystemVolumeProvider`, backed by a private
  filesystem root and a durable SQLite metadata database.
- A volume is single-writer: one workload generation may attach it at a time.
  The attachment claim is durable and generation-fenced.
- Workload containers receive only provider-resolved bind mounts. The API never
  accepts a host filesystem path from a deployment request.
- A volume is detached when its scoped workload stop completes. A crash does
  not automatically clear the claim; this is deliberate fail-closed behavior
  until the operator verifies the old container is no longer using the data.
- Volumes are node-affine. The current controller deployment path accepts
  persistent mounts only when the volume is on its local node. A workload with
  persistent volumes is not silently rescheduled to another node.
- Snapshot creation requires a detached volume. This gives a stable,
  crash-consistent filesystem image; it does not promise application-level
  consistency for databases that were not cleanly stopped.
- Snapshot archives include a versioned manifest and SHA-256 digest. Restore
  verifies the digest and manifest, rejects traversal paths, symlinks, hard
  links and special files, stages extraction in a private temporary directory,
  and atomically publishes the new volume only after validation.
- Snapshots and backups have independent retention limits. Defaults are 20
  snapshots and 100 backups per volume.
- The provider reserves declared capacity during admission and checks actual
  usage when attaching and snapshotting. Admission-only directories do **not**
  enforce a hard per-volume write or inode quota. Do not treat
  `capacity_bytes` as a kernel quota unless a supported kernel quota backend
  is configured and its reported hard limit is verified.
- On Linux, `XFSProjectQuotaBackend` can enforce both hard block and inode
  limits on an XFS mount with project quotas enabled (`prjquota` or
  `pquota`). It assigns a unique project ID per volume, verifies the reported
  hard limits, and rolls back partial setup. An optional `inode_limit` is
  accepted only when this backend is active; otherwise provisioning fails
  closed. Existing admission-only volumes are not silently upgraded when the
  quota backend is enabled: they remain inaccessible until migrated through an
  explicit, verified procedure.
- The current filesystem provider does not encrypt volume contents or backup
  archives. Protect the node's storage filesystem with OS-level disk encryption
  and restrict access to the provider root. Encrypted remote backup storage is
  a separate provider requirement.

## API

All routes below use the authenticated loopback API and require
`Authorization: Bearer <token>`. The API does not accept raw host paths and redacts provider filesystem paths from returned volume, snapshot, and backup records.

Create a volume:

```http
POST /v1/volumes
Content-Type: application/json

{
  "scope": "project-a",
  "volume_id": "database",
  "capacity_bytes": 10737418240,
  "inode_limit": 200000
}
```

List or inspect volumes:

```http
GET /v1/volumes?scope=project-a
GET /v1/volumes/database?scope=project-a
```

Delete a volume (only while detached):

```http
DELETE /v1/volumes/database?scope=project-a
```

A workload deployment may request mounts in its `config`:

```json
{
  "volumes": [
    {
      "volume_id": "database",
      "mount_path": "/var/lib/application",
      "read_only": false
    },
    {
      "volume_id": "static-assets",
      "mount_path": "/srv/assets",
      "read_only": true
    }
  ]
}
```

Mount paths must be absolute, normalized, non-root, non-overlapping paths.
The volume IDs must already exist in the project and belong to the node selected
for the workload. The runtime refuses missing providers, mismatched nodes,
conflicting attachments, or a second workload generation attempting to mount
the same single-writer volume.

## Snapshots and backups

Stop the workload and wait for its stop acknowledgement before snapshotting:

```http
POST /v1/volumes/database/snapshots
Content-Type: application/json

{"scope": "project-a"}
```

List snapshots:

```http
GET /v1/snapshots?scope=project-a&volume_id=database
```

Create a retained backup from a snapshot:

```http
POST /v1/snapshots/<snapshot_id>/backups
Content-Type: application/json

{}
```

Backups are independent archive copies with the same SHA-256 integrity value.
They can be copied to another node's configured import directory:

```text
<node-data-dir>/storage/imports/
```

After copying the `.tar` archive there, register it on the target node:

```http
POST /v1/backups/import
Content-Type: application/json

{
  "scope": "project-a",
  "filename": "database-backup.tar",
  "backup_id": "database-backup-from-node-a",
  "sha256": "<sha256 from the source backup record>"
}
```

Restore a snapshot or imported backup into a **new** volume ID:

```http
POST /v1/snapshots/<snapshot_id>/restore
Content-Type: application/json

{"new_volume_id": "database-restored"}
```

```http
POST /v1/backups/<backup_id>/restore
Content-Type: application/json

{"new_volume_id": "database-restored-on-node-b"}
```

A restore never overwrites an existing volume. The target node's provider
assigns the restored volume to its own node identity. The source archive remains
available until retention or explicit deletion removes it.

## Managing a remote node directly

A remote node's agent has its own provider under that node's configured
`data_dir/storage`. Until controller-to-node volume-management operations are
added to the mTLS gateway, an operator can manage that provider on the node
through SSH using the storage CLI.

For example, after copying a source backup archive into the target node's
`<data_dir>/storage/imports/database-backup.tar`:

```bash
python -m control_plane.storage_cli \
  --root-dir /var/lib/aegis/node-b/storage \
  --node-id node-b \
  backup import \
  --filename database-backup.tar \
  --backup-id database-backup-from-node-a \
  --scope project-a \
  --sha256 <source-backup-sha256>

python -m control_plane.storage_cli \
  --root-dir /var/lib/aegis/node-b/storage \
  --node-id node-b \
  backup restore \
  --backup-id database-backup-from-node-a \
  --new-volume-id database-restored
```

The CLI is also available for local volume provisioning, listing, deletion,
snapshot creation/listing/restoration, and backup creation/listing/deletion.
It redacts host paths in its output. The operator must ensure the supplied
`--node-id` matches the node's configured stable identity.

## Operational limitations and remaining hardening

The portable archive import/restore path is tested with two independent
provider roots and different node IDs. The remote node runtime also has its
own node-local provider so it can mount a volume that has been provisioned on
that node. The current controller API does not yet provision or inspect a
remote node's volume through the mTLS gateway; controller-managed deployment
with persistent volumes is therefore local-node-only.

Other work still required before treating storage as production-grade:

- OS-enforced per-volume quotas (for example, Linux project quotas on a
  supported filesystem), rather than admission reservations alone.
- Encrypted volume and backup storage with managed key rotation.
- Remote node volume-management operations over the authenticated mTLS channel.
- Online/application-consistent snapshots, replication, and automatic failover.
- Backup restore drills and retention/restore-point policies validated against
  an operator's recovery-point and recovery-time objectives.

The current implementation provides durable local volumes and a tested,
integrity-checked portable restore path. It does not claim replicated or
high-availability block storage.

## Kernel quota deployment notes

The XFS backend is opt-in and Linux-specific. Format and mount a dedicated XFS
filesystem with project quota support, ensure `xfs_quota` and `findmnt` are
installed, and configure the storage root on that mount. For example, a mount
entry may use `prjquota` in its options. Run the service with the privileges
required to assign XFS project IDs and limits. Do not enable the backend on
ext4, btrfs, overlay filesystems, or a mount where quota accounting/enforcement
is off; preflight rejects those configurations. The hard block quota is rounded
down to whole KiB so enforcement never exceeds the requested byte limit.
The inode quota is a separate hard count and is reported as
`inode_quota_enforced` in volume records. Without this backend, leave
`inode_limit` unset; admission checks alone are not a kernel enforcement
boundary.
