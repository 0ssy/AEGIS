# AEGIS control-plane integration

This document describes the current repository implementation and its explicit limitations. It is not a claim that AEGIS is already a production distributed runtime.

## Control-plane lifecycle

`control_plane.orchestrator.AegisControlPlane` composes existing telemetry and intelligence modules through the following lifecycle:

`Observe -> Normalize -> Detect -> Investigate -> Decide -> Plan -> Authorize -> Act -> Verify -> Remember`

The `process()` path performs observation, normalization, detection, investigation, advisory reasoning, and planning. Authorization and action remain explicit and delegate to the existing approval controller and execution engine. Intelligence output cannot approve itself or bypass the execution allow-list.

## Core contracts

`control_plane.contracts` defines `Command`, `Event`, `Query`, `ResourceRef`, `Ownership`, and `LifecycleStage`. The current contract version is `1.1`.

Commands carry actor, target, authorization context, idempotency key, correlation ID, causation ID, command ID, and creation time. Events carry version, correlation and causation context, event ID, and occurrence time.

Ownership values are `AEGIS`, `ADOPTED`, and `EXTERNAL`. Registration does not imply adoption; adoption does not grant unlimited authority.

## Node identity and persistence

- `NodeRegistry` enforces explicit approval before trusted heartbeats and rejects mismatched identities.
- `NodeStateStore` stores versioned JSON snapshots using atomic file replacement.
- `PersistentNodeRegistry` stages each mutation and publishes it only after the snapshot is successfully saved.
- A node restored from disk is not considered online merely because its last persisted record said ONLINE. It is restored OFFLINE and must send fresh health evidence.

The JSON store is a single-process local persistence foundation. It is not replicated storage or a multi-controller transactional database.

## Agent message boundary and signed envelopes

`NodeAgentTransportBoundary` validates message shape, contract version, trusted node identity, increasing sequence, duplicate message IDs, and an injected authenticator.

`control_plane.secure_transport` adds HMAC-SHA256 signed envelopes, credential expiry/revocation checks, and nonce replay protection. The replay cache is bounded and fails closed at capacity rather than evicting still-valid nonces. Credential secrets are hidden from object representations.

Important limitations:

- The current credential provider is in-memory and intended for development/testing. No production secret-at-rest/key-management adapter is included.
- The default replay guard is in-memory. `SQLiteReplayGuard` can persist nonce/expiry records, message IDs, and per-node monotonic sequence state across process restarts when configured with a file-backed database.
- HMAC envelopes do not provide confidentiality, mutual TLS, key distribution, or a socket/network server.
- The transport does not execute remote commands.
- Production key issuance, rotation, storage, transport security, and node-side authorization remain required work.

## Placement and orchestration

`control_plane.placement` provides deterministic capability-aware placement and bounded dispatch orchestration. It tracks reservations and per-node desired/actual workload sets in memory. It does not start processes or containers itself; a caller-supplied dispatch function represents that boundary.

The local placement foundation includes retry after a failed node dispatch, heartbeat-based failure marking, duplicate suppression within one process, and per-node reconnect delta calculation. It is not yet durable workload reconciliation or production multi-node execution.

## Project-scoped node execution

Reconciliation commands now carry their project scope for every mutating operation, including start, stop, and restart. The command inbox accepts only that optional scope metadata for non-start operations; arbitrary operation payloads remain rejected.

The node agent can use a scope-aware desired-generation resolver. When configured, it validates the requested workload generation against the exact project scope rather than a process-wide workload ID. Existing single-argument resolvers remain supported for compatibility.

The Docker adapter derives managed container names from node, project scope, workload ID, and generation. Scope-aware stop, restart, and inspect operations verify the project label before acting. This prevents two projects that both call a workload web from resolving to the same container identity on one node.

Compatibility note: direct legacy runtime calls without a scope retain the previous container-name derivation. New control-plane reconciliation commands include scope and use the scope-aware runtime methods when available.

## Durable scheduler coordination

`control_plane.durable_scheduler.DurableSchedulerStore` uses SQLite transactions for controller leases, monotonic controller epochs, workload leases, fencing checks, and dispatch records.

- Use a file path for local persistence across process restarts.
- The default `:memory:` database is intended for tests and development.
- Live workload leases cannot be moved to another node by reacquiring them.
- A dispatch record must match the active workload lease target.
- Expired leases can be queried for recovery.

This is a local coordination primitive, not distributed consensus, multi-host leader election, or proof of exactly-once remote execution. Agent-side fencing and workload-generation semantics still need to be designed and tested.

## AI integration boundary

`intelligence.ai_advisor.AIAdvisor` is optional advisory functionality. It receives incident and deterministic root-cause evidence. It cannot record approvals, execute remediation, issue shell commands, or bypass the execution allow-list.

The default mode is deterministic and local. An external advisory endpoint is optional and must never become a control-plane availability dependency.

## Current next engineering work

1. Replace in-memory credential and replay state with a durable, protected credential/replay design before production transport.
2. Define node-agent command/acknowledgement contracts, including operation IDs, workload generations, controller fencing tokens, deadlines, and cancellation.
3. Implement a node-side executor with an allow-listed workload lifecycle.
4. Persist desired/actual workload state and make reconciliation restart-safe.
5. Integrate persistent node state and scheduler state into a single startup/shutdown lifecycle.
6. Add end-to-end tests for process restarts, duplicate delivery, partitions, stale controller epochs, and node reconnection.

Networking, storage, developer deployment workflows, provider adapters, and managed hosting remain in the integrated AEGIS v1 scope and will be built on these contracts.
