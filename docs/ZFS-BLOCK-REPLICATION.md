# Encrypted incremental ZFS replication

AEGIS includes an optional `ZFSBlockReplicationProvider` for periodic,
incremental block-level replication. It uses raw ZFS send streams
(`zfs send -w`) so encryption metadata is preserved, sends the stream over
strict-host-key SSH, and receives it into an unmounted, read-only destination
dataset. Each checkpoint records the source snapshot GUID; destination
verification compares the received GUID before the checkpoint is accepted.

This is periodic asynchronous replication, not synchronous DRBD. The configured
`VolumeReplicationPolicy.interval_seconds` bounds the intended replication
interval; actual RPO also includes snapshot/send/receive duration and failures.
The local filesystem archive provider remains the default and is unchanged.

## Prerequisites

- OpenZFS installed on both source and destination nodes, with compatible
  feature flags and raw-send support.
- The source volume is a ZFS dataset with encryption enabled (not
  `encryption=off`). The provider refuses unencrypted sources.
- The remote parent dataset for each project/volume is pre-created and owned
  by the AEGIS operator. The provider never creates or destroys dataset roots.
- SSH key authentication, a pinned known-hosts file, and an owner-only private
  identity file. Host-key checking is mandatory.
- A destination mountpoint resolver that returns the exact node-local volume
  path expected by the storage provider.
- The destination encryption key must be loaded before promotion; promotion
  fails unless ZFS reports `keystatus=available`.

## Configure

Construct the provider on the source node:

```python
from control_plane.zfs_replication import ZFSBlockReplicationProvider
from control_plane.ipmi_fencing import IPMIStonithFencer

fencer = IPMIStonithFencer(
    source_bmc_by_node={
        "node-a": {
            "host": "10.0.0.50",
            "username": "aegis-fence",
            "password_file": "/etc/aegis/secrets/node-a-bmc-password",
        }
    },
    signing_key_file="/etc/aegis/secrets/fencing-proof-key",
)

zfs = ZFSBlockReplicationProvider(
    source_node_id="node-a",
    destination_node_id="node-b",
    local_dataset_root="tank/aegis",
    remote_dataset_root="tank/aegis-replica",
    remote_host="node-b-oob.example.net",
    remote_user="aegis",
    identity_file="/etc/aegis/ssh/zfs-replication",
    known_hosts_file="/etc/aegis/ssh/known_hosts",
    # Resolve this from the destination node's actual volume provider.
    destination_mountpoint=destination_volume_mountpoint,
    temporary_dir="/var/lib/aegis/zfs-streams",
    verify_fencing_proof=fencer.verify,
)

runtime.configure_volume_replication(
    source_online=source_health_probe,
    replication_provider=zfs,
    fence_source=fencer,
    verify_fence=fencer.verify,
)
```

For application-consistent checkpoints, pass a
`QuiescedCheckpointProvider(zfs.create_checkpoint, quiesce=..., resume=...)`
as `checkpoint_provider`. The application adapter must return a release token
and resume successfully; a failed resume prevents checkpoint publication.

## Replication and promotion behavior

1. A unique local snapshot is created.
2. The provider finds the latest AEGIS snapshot on the destination and compares
   its GUID with the local common base. If no common base exists, incremental
   replication fails closed rather than guessing.
3. The provider creates a raw full or incremental ZFS send stream, hashes it
   without loading the stream into memory, and transfers it over SSH.
4. The destination receives the stream read-only and unmounted. A matching
   snapshot GUID and SHA-256 receipt are required before the coordinator
   records the checkpoint.
5. Snapshot retention keeps a bounded window and preserves the latest common
   base on the source. Failed retention cleanup is recorded as a warning.
6. Promotion requires a current, verified checkpoint and a valid source
   fencing proof. The destination must be read-only, unmounted, and have its
   encryption key loaded. It is made writable and mounted only after those
   checks. Failed promotion attempts roll the destination back to read-only
   and unmounted where possible.

The provider does not silently fall back to archive copying, non-raw sends,
mutable tags, or writable destination datasets. A source dataset, destination
parent, key, SSH identity, or snapshot mismatch stops replication.

## Operational release gate

Before enabling failover, run a real two-node test that includes incremental
writes, interrupted send/receive, source network partition, out-of-band source
power-off, destination key unlock, promotion, application read/write checks,
and a controlled source rejoin. The source must remain fenced and must not
automatically remount as a writer when power returns. A successful mocked test
does not certify ZFS feature compatibility, BMC reliability, or split-brain
safety on the operator's hardware.
