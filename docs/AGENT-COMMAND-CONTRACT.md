# AEGIS Node-Agent Command Contract

Status: implemented as a durable acceptance boundary; workload execution is not implemented by this increment.

## Purpose

The command contract defines how the control plane can address one node with a versioned, declarative workload operation. The receiving node validates the request and durably records acceptance before any future executor is allowed to act.

A successful acceptance means only that the instruction is stored for later processing. The separate local NodeAgent execution layer rechecks the controller fence, command deadline, and desired workload generation before invoking the OCI runtime. It does not make command acceptance equivalent to execution. See NODE-AGENT-EXECUTION.md for runtime constraints and limitations.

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

For `START_WORKLOAD`, the current payload contract accepts an immutable SHA-256 OCI image ID, the `oci` runtime, and optional bounded configuration. Configuration is limited to declarative environment values, CPU/memory limits, restart policy, and normalized working directory. Other operations currently accept no payload. Shell commands, executable strings, unsupported configuration fields, mutable image tags, and arbitrary operation names are rejected.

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
9. Claims accepted commands under a worker ID and expiring lease, preventing two workers sharing the same SQLite inbox from executing one command concurrently.
10. Reclaims PROCESSING commands after their lease expires and increments an attempt counter. Terminal acknowledgement requires the live claim owner; a stale worker cannot acknowledge after another worker reclaims the command.

The caller must obtain the current controller identity and epoch from the trusted control-plane lease store. The inbox does not elect controllers or independently prove lease ownership.

## Acknowledgements

`AgentCommandAcknowledgement` provides a versioned shape for acceptance and terminal execution outcomes. The inbox records `ACCEPTED` when it commits a command and exposes a durable `acknowledge()` transition for `SUCCEEDED`, `FAILED`, or `REJECTED`. Acknowledgements must match the accepted command's node, workload, generation, controller epoch, and correlation ID. Exact terminal retries are idempotent; conflicting terminal outcomes are rejected. Terminal commands no longer consume pending-inbox capacity.

The inbox distinguishes ACCEPTED, PROCESSING, and terminal command states. A duplicate delivery while a command is PROCESSING returns the original acceptance identity without releasing or stealing the active claim.

The acknowledgement transition is an agent-facing persistence contract, not an executor. No component in this increment performs workload operations or independently proves that a reported outcome is true.

## Explicit non-goals

This increment does not implement:

- A network listener, TLS/mTLS, or remote message delivery.
- Agent installation, daemon lifecycle, credential issuance, or key rotation.
- Workload execution, container runtime integration, process supervision, or artifact retrieval.
- An executor that performs workload operations or independently verifies reported outcomes.
- Retry scheduling and delivery guarantees across a network.
- A distributed consensus protocol or multi-controller failover.

Those capabilities must be implemented as separate, tested layers. In particular, an executor must revalidate command generation and fencing at execution time; acceptance alone must never grant indefinite authority to run.
