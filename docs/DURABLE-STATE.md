# Durable Desired and Actual State

Status: implemented as a transactional SQLite repository for complete resource snapshots. It provides local durability and optimistic concurrency; it is not a distributed consensus store.

## Model

Each state envelope belongs to a non-empty scope and contains unique provider/resource-type/resource-ID identities. Desired and actual snapshots are stored independently:

- Desired state records what AEGIS intends to exist.
- Actual state records the latest observation reported by an execution adapter or provider.
- Reconciliation compares the two snapshots and returns deterministic drift evidence. It does not mutate resources or issue commands.

Resource ownership and metadata are preserved with each resource reference. The store rejects duplicate identities, unsupported contract versions, malformed resource references, non-object specs/metadata, and timestamps without timezone information.

## Persistence and concurrency

`SQLiteStateRepository` supports:

- Atomic full-snapshot replacement for desired state.
- Atomic full-snapshot recording for actual state.
- Independent monotonically increasing desired and actual revisions per scope.
- Optional expected-revision checks to reject stale writers.
- Idempotent writes: an unchanged snapshot does not advance its revision.
- File-backed WAL storage with FULL synchronous durability.
- Atomic loading of desired state, actual state, and both revisions from one read transaction.
- Restart persistence and deterministic reconciliation after reopen.

An update replaces the complete snapshot for its scope. Callers must not submit partial lists unless they intend omitted resources to be removed from that side of the snapshot.

## Failure semantics

Writes use SQLite immediate transactions. A failed validation, stale expected revision, serialization error, or database error rolls back the entire update. The previous committed snapshot remains readable.

The repository is a single-host local persistence adapter. SQLite does not provide cross-host consensus, multi-region replication, distributed leader election, or remote failover. A production distributed control plane will require an explicitly selected coordination/database backend and conformance tests.

## Not yet connected end-to-end

This repository is not yet the authoritative store for every scheduler and deployment path. The placement layer still has in-memory workload tracking, and no periodic reconciliation loop currently turns persisted drift into fenced node commands. That integration is a subsequent milestone.
