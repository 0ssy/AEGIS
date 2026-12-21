# Durable Command Outbox

Status: implemented as a SQLite-backed, leased, at-least-once delivery mechanism. It is local to one host/database and is not a distributed message broker.

## Why the outbox exists

Reconciliation must not lose an approved action if the process crashes between planning and node delivery. The command outbox is stored in the same SQLite database as desired/actual state. It stages commands transactionally only when the state revisions used by the plan still match.

The flow is:

1. Read one desired/actual snapshot and plan authorized commands.
2. Atomically verify the snapshot revisions and persist all commands to the outbox.
3. A dispatcher claims pending commands under a time-limited worker lease.
4. The dispatcher delivers to the node-local SQLite inbox.
5. The node inbox performs its own command validation and idempotent acceptance.
6. The dispatcher marks the outbox record delivered only after inbox acceptance commits.

## Delivery semantics

Delivery is at-least-once, not exactly-once. If a dispatcher crashes after the node inbox commits but before the outbox acknowledgement, the lease expires and another worker redelivers the same command. The node inbox's idempotency key suppresses the duplicate and returns its original persisted acknowledgement.

The outbox provides:

- Atomic staging against desired and actual state revisions.
- Worker leases with expiry and reclaim after process failure.
- Lease-owner checks for acknowledgement, release, and dead-letter transitions.
- Bounded retry attempts with exponential backoff.
- Permanent rejection/dead-letter behavior for stale controller fences, expired commands, invalid payloads, and idempotency conflicts.
- Restart persistence.
- Targeted dispatch of one reconciliation batch.

## Recovery behavior

A transient delivery failure returns the command to PENDING with a bounded delay. When the configured maximum attempt count is reached, it moves to DEAD_LETTER for operator inspection. A stale worker cannot acknowledge or release a command after its lease expires.

If the node inbox accepts a command but the outbox acknowledgement cannot be committed, the dispatcher reports DELIVERY_UNCONFIRMED. It deliberately does not assume failure: the command may already be durable at the node and will be safely redelivered after lease expiry.

## Boundaries

The outbox and node inbox are local SQLite stores. This does not provide cross-host leader election, multi-region replication, a distributed transactional database, remote authenticated transport, or global exactly-once execution. Multiple dispatcher processes can coordinate through the same SQLite database on one host; a multi-host deployment needs a database/queue backend with equivalent lease and idempotency semantics.
