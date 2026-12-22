# Remote node storage management

## Architecture

The controller submits storage operations through the durable command outbox.
The outbox dispatcher sends the versioned command over the node's existing
signed mTLS command transport. The node verifies controller identity, lease,
epoch, replay protection, and command deadline before accepting the operation.
The node agent executes the operation against its own node-local volume
provider and returns a terminal acknowledgement over the authenticated
acknowledgement channel.

Remote commands are asynchronous. HTTP 202 means the node accepted the command
for execution, not that the volume operation has completed. Poll the command
status endpoint until it reports a terminal `SUCCEEDED`, `FAILED`, or
`REJECTED` result.

## API

The local control-plane API remains loopback-only and requires its bearer token.
Remote storage operations use:

```http
POST /v1/nodes/{node_id}/storage
Authorization: Bearer <local-control-plane-token>
Idempotency-Key: <unique-client-operation-key>
Content-Type: application/json
```

Supported action payloads:

```json
{"action":"provision","scope":"project-a","volume_id":"database","capacity_bytes":1073741824}
{"action":"inspect","scope":"project-a","volume_id":"database"}
{"action":"delete","scope":"project-a","volume_id":"database"}
{"action":"snapshot","scope":"project-a","volume_id":"database"}
{"action":"restore_snapshot","scope":"project-a","snapshot_id":"snapshot-id","new_volume_id":"database-restored"}
{"action":"backup","scope":"project-a","snapshot_id":"snapshot-id"}
{"action":"list_volumes","scope":"project-a"}
{"action":"list_snapshots","scope":"project-a","volume_id":"database"}
{"action":"list_backups","scope":"project-a","volume_id":"database"}
{"action":"delete_snapshot","scope":"project-a","snapshot_id":"snapshot-id"}
{"action":"delete_backup","scope":"project-a","backup_id":"backup-id"}
```

The `Idempotency-Key` is required and must be reused for retries of the
same logical operation. Use a new key for a distinct operation. The response
includes a `command_id`. Poll:

```http
GET /v1/nodes/{node_id}/storage/commands/{command_id}?scope=project-a
Authorization: Bearer <local-control-plane-token>
```

Before terminal acknowledgement, the response reports outbox delivery state
and whether an error occurred without returning raw internal error strings.
After acknowledgement, it returns the terminal node status and structured
result. Node-local filesystem paths and provider/subprocess error details are
deliberately omitted from all remote responses.

## Import a backup from a remote node

To stream a remote backup to the controller and import it into the controller's
local storage provider, call:

```http
POST /v1/nodes/{node_id}/storage/backups/{remote_backup_id}/import
Authorization: Bearer <local-control-plane-token>
Content-Type: application/json

{"scope":"project-a","backup_id":"local-backup-id"}
```

The gateway requires a trusted, online source node. The node verifies the
controller's signed export request and mTLS identity, checks project scope,
and streams the archive with a node-signed metadata envelope. The controller
verifies the node signature, byte count, and SHA-256 before importing. If the
backup is encrypted, the local provider must have the matching backup key in
its keyring. Repeating an import with the same local backup ID and identical
archive content returns the existing record; conflicting content is rejected.

## Safety properties

- The target node must be TRUSTED and ONLINE at submission time.
- The command is staged in SQLite before delivery; the normal at-least-once
  outbox dispatcher and node inbox idempotency protect retries.
- The signed mTLS command envelope carries the live controller identity,
  epoch, sequence, nonce, and lease deadline.
- Storage commands do not modify workload-generation fencing records.
- Every operation requires an explicit project scope. Snapshot and backup
  restore/delete operations verify the resource's stored scope before acting.
- The node only operates on its own configured volume provider. The controller
  cannot supply a host path.
- Host paths and archive filesystem paths are never returned to the controller.
- The final acknowledgement is persisted only when it matches the staged
  outbox command identity.

## Limitations

This provides remote management of node-local volumes, snapshots, and backups,
including authenticated backup export/import. It does not replicate live
volume contents, provide application-consistent online snapshots, or
automatically fail over volumes.
