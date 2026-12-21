# Leader-Elected Reconciliation Service

Status: implemented as a callable local service loop using the SQLite controller lease and the persisted state/outbox pipeline.

## Lifecycle

The service is constructed with a unique controller instance ID, the state repository, durable scheduler store, reconciliation controller, and a node-inbox resolver.

On each cycle it:

1. Acquires the controller lease or renews its existing lease.
2. Enumerates persisted scopes.
3. Renews the lease before each scope.
4. Reads a consistent desired/actual snapshot and plans policy-authorized actions.
5. Stages commands in the transactional outbox against the snapshot revisions.
6. Dispatches those commands through the leased outbox dispatcher.
7. Revalidates the live controller lease before delivery.

Only one controller ID may hold the live lease in the shared SQLite scheduler database. When the lease expires, a new controller acquires a higher fencing epoch. Command IDs include the controller epoch, so a new leader produces fresh command identities rather than colliding with stale commands from a previous epoch.

## Running the loop

Call `run_once()` for one reconciliation cycle, or call `run_forever(stop_event, interval_seconds=...)` from a supervised process. The caller owns process lifecycle, shutdown signals, logging, and service supervision. Errors are passed to the optional error callback; the loop continues unless the caller sets the stop event.

Each controller instance must have a unique controller ID. Reusing one ID across multiple independent processes would make them appear to be the same lease owner and is not a supported deployment pattern.

## Guarantees and limits

- SQLite lease acquisition and renewal are transactional and fenced by monotonically increasing epochs.
- A controller that loses or outlives its lease cannot enqueue through the service's live-fence callback.
- Outbox commands are staged against the exact desired/actual revisions used for planning.
- Outbox delivery remains at-least-once and uses idempotent node inbox acceptance.
- A lease database shared by multiple processes on one host can coordinate a single active controller.

This is not yet a production HA control plane. It does not provide multi-host consensus, remote database replication, authenticated remote agent transport, a supervisor/packaging unit, multi-tenant authorization, or a durable policy store. For a multi-host control plane, replace SQLite coordination with a backend that provides equivalent atomic lease and fencing semantics.
