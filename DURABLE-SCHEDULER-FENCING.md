# Durable scheduler state and controller fencing

This increment adds transactional SQLite coordination for local and self-hosted AEGIS controllers.

## Implemented

- `DurableSchedulerStore` creates versioned coordination tables for controller leases, workload leases, and dispatch outcomes.
- Controller ownership uses a monotonically increasing epoch. A controller with an old epoch is fenced from scheduling writes.
- Controller leases expire and can be acquired by a successor after the lease deadline.
- Workload leases record the selected node, controller epoch, lease deadline, and retry attempt count.
- Accepted dispatch outcomes are durable and idempotent. A repeated accepted workload returns the original node instead of dispatching again.
- Expired workload leases are queryable for crash recovery.
- Transaction failure injection verifies that scheduling state is rolled back rather than partially committed.

## Verification

The focused tests cover stale-controller fencing, live lease conflicts, lease attempt progression, duplicate dispatch suppression, transaction rollback, and recovery of expired workloads. The store uses SQLite transactions and `BEGIN IMMEDIATE` for local serialization.

## Scope boundaries

This is a local transactional coordination backend. It is not distributed consensus, a PostgreSQL implementation, a network lock service, or proof of multi-host production failover. A deployment must provide durable storage, clock and process supervision, backup, migration, and operational recovery procedures before making production claims. Controller fencing protects AEGIS state writes; it does not terminate work that a previously active process already started.
