# AEGIS Node-Agent Command Contract

Status: implemented as a durable acceptance boundary; workload execution is not implemented by this increment.

## Purpose

The command contract defines how the control plane can address one node with a versioned, declarative workload operation. The receiving node validates the request and durably records acceptance before any future executor is allowed to act.

A successful acceptance means only that the instruction is stored for later processing. It does not mean a workload was started, stopped, restarted, inspected, or verified.

## Contract

Each `AgentCommand` carries:

- Schema version.
- Unique command ID and idempotency key.
- Target node ID.
- Workload ID and generation.
- Allow-listed operation.
- Controller ID and fencing epoch.
- Correlation ID.
- Issue time and deadline.
- Operation-specific declarative payload.

Supported operations are `START_WORKLOAD`, `STOP_WORKLOAD`, `RESTART_WORKLOAD`, and `INSPECT_WORKLOAD`.

For `START_WORKLOAD`, the current payload contract accepts an artifact identifier, an allow-listed runtime (`oci` or `python`), and optional bounded configuration. Other operations currently accept no payload. Shell commands, executable strings, and arbitrary operation names are rejected.

## Acceptance guarantees

The SQLite-backed `AgentCommandInbox`:

1. Rejects unsupported schema versions and malformed identities.
2. Rejects commands addressed to another node.
3. Requires the controller ID and epoch to match the trusted current fence supplied by the caller.
4. Rejects expired commands and issue timestamps outside the configured clock-skew allowance.
5. Validates the operation allowlist and operation-specific payload.
6. Enforces idempotency for command IDs and node-scoped idempotency keys.
7. Persists acceptance transactionally and survives process restarts when configured with a file-backed database.
8. Fails closed when the bounded inbox reaches capacity.

The caller must obtain the current controller identity and epoch from the trusted control-plane lease store. The inbox does not elect controllers or independently prove lease ownership.

## Acknowledgements

`AgentCommandAcknowledgement` provides a versioned shape for command acceptance and later execution outcomes. This increment emits `ACCEPTED` only. The other statuses are contract values, not evidence that an executor exists.

## Explicit non-goals

This increment does not implement:

- A network listener, TLS/mTLS, or remote message delivery.
- Agent installation, daemon lifecycle, credential issuance, or key rotation.
- Workload execution, container runtime integration, process supervision, or artifact retrieval.
- Durable execution/acknowledgement transitions or retry scheduling.
- A distributed consensus protocol or multi-controller failover.

Those capabilities must be implemented as separate, tested layers. In particular, an executor must revalidate command generation and fencing at execution time; acceptance alone must never grant indefinite authority to run.
