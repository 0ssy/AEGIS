# Deterministic Placement and Multi-Node Orchestration

This increment adds a local-first scheduler and orchestration boundary for AEGIS v1.

## Implemented

- `DeterministicScheduler` filters for trusted, online nodes with sufficient CPU, memory, runtimes, and labels, then chooses the first eligible node in stable node-ID order.
- `MultiNodeOrchestrator` dispatches through an injected sender, retries boundedly, marks a rejecting node offline, and suppresses duplicate workload IDs after acceptance.
- `NodeLocalStateBoundary` keeps desired and actual workload sets scoped to an individual node. Reconnect reconciliation returns only that node's deterministic start/stop delta.
- Heartbeat age detection marks stale online nodes offline using an injected clock for deterministic tests.

## Safety and scope boundaries

Placement is a control-plane decision, not remote execution. The sender callback remains deployment-specific; this module does not open sockets, provide TLS, issue credentials, or execute commands. A rejected dispatch is treated as a local failure signal and causes a bounded retry on another eligible node; it does not claim that a remote process was stopped or rolled back.

Resource reservations are in-memory and local to the scheduler. They are suitable for single-process and self-hosted validation, not replicated scheduling, distributed locking, or production-scale consensus. Ownership and authority remain explicit in the node registry; registration and placement do not grant unlimited control over externally managed resources.
