# Volume checkpoint replication and fencing-gated failover

AEGIS now has a durable coordinator for scheduled volume checkpoint replication
and a failover state machine. It includes a `RemoteGatewayBackupReplicator`
adapter for the existing signed mTLS backup transfer path; it does not mistake
a copied backup for a live, continuously synchronized block replica.

## Checkpoint replication

A replication policy binds one project volume to a source node and a different
destination node. On each interval, the configured snapshot/backup adapter
creates a consistent checkpoint, the remote gateway transfers it to the
destination, and a verifier confirms the destination node identity and exact
SHA-256 before the checkpoint is committed as a recovery point. Failures mark
the policy DEGRADED and preserve the previous verified checkpoint. After a
verified checkpoint is committed, the local provider prunes old backup and
snapshot archives according to its configured retention counts. A retention
failure is recorded as a maintenance warning and does not invalidate the
newly verified recovery point.

The provider callback must produce a crash-consistent or application-consistent
snapshot. The current local filesystem provider only snapshots detached
volumes; it is not an online snapshot provider. A live deployment must supply
an application quiescence or storage-native snapshot implementation before
enabling periodic checkpoints without workload interruption.

A local runtime can supervise the configured replication policies:

```python
runtime.attach_remote_gateway(remote_gateway)
runtime.configure_volume_replication(
    remote_gateway=remote_gateway,
    source_online=trusted_node_is_online,
    fence_source=host_fencing_provider.fence,
    verify_fence=host_fencing_provider.verify,
    promote_replica=destination_volume_promoter.promote,
)
runtime.volume_replication_store.create_policy(
    scope="project-alpha",
    volume_id="database",
    source_node_id="node-a",
    destination_node_id="node-b",
    interval_seconds=300,
    max_checkpoint_age_seconds=900,
    unreachable_grace_seconds=60,
    now=datetime.now(timezone.utc),
)
runtime.start()
```

The runtime uses its local encrypted filesystem provider to create detached
volume checkpoints and the remote gateway adapter to copy them. Configure
`storage_keyring` and `active_storage_key_id` when constructing the runtime;
unencrypted backups are rejected. Replication workers start only for policies
already stored before `runtime.start()`. The source must be the local runtime
node for the built-in checkpoint provider; remote-source snapshot creation
requires a separate provider callback.

## Control-plane API

The local runtime persists policy and checkpoint history in
`volume-replication.sqlite`. Authenticated operators can inspect it with:

- `GET /v1/volume-replications` (optional `scope` filter)
- `GET /v1/volume-replications/{replication_id}` (policy, verified checkpoints,
  and append-only events)

These are read-only endpoints. Policy creation and provider wiring remain
operator-controlled until a host-specific snapshot/fencing implementation is
configured.

## Failover

The coordinator observes source-node health and waits for the configured
unreachable grace period. It refuses promotion if there is no verified
destination checkpoint or the latest checkpoint is older than the configured
maximum recovery-point age.

Promotion additionally requires a fencing provider that returns a signed,
time-bounded `FencingProof`, a verifier that validates that proof, and a
promotion adapter that attaches the destination volume and updates workload
placement. The proof must bind the exact volume, source node, and a strictly
increasing fencing epoch. Without all three adapters, automatic failover is
disabled. A heartbeat timeout or a copied backup alone is never proof that the
source can no longer write.

## Current release boundary

The coordinator and tests provide durable policy/checkpoint orchestration and
fencing-gated state transitions. They do not implement continuous block-level
replication, application-consistent online snapshots, shared-storage
reservations, STONITH/IPMI fencing, or a production destination promotion
adapter. Do not enable automatic failover until a host-specific fencing
provider has been validated against split-brain and partition scenarios.


## Application quiescence adapter

`QuiescedCheckpointProvider` composes an application quiesce/resume protocol with a storage checkpoint callback. The application adapter must pause writes or flush its own transaction/log state and return an opaque release token. A checkpoint is not returned to the replication coordinator until the resume callback succeeds. If snapshot creation fails, resume is still attempted; if resume fails, the checkpoint is deliberately not published as a recovery point. This prevents the coordinator from treating an uncertain application state as verified.

Example:

```python
checkpoint_provider = QuiescedCheckpointProvider(
    storage_native_online_checkpoint,
    quiesce=database_adapter.quiesce,
    resume=database_adapter.resume,
)
```

The storage callback must itself use an online-capable, crash-consistent storage primitive (for example, an appropriately validated LVM thin snapshot). The built-in local filesystem provider still supports detached-volume snapshots only; wrapping it does not remove that limitation. The application adapter and storage provider must be validated together on the target host, including crash, timeout, and resume-failure injection.
