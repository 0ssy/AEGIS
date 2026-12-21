# Local Node-Agent Execution

Status: implemented as a local, single-worker execution path using a Docker-compatible OCI CLI. This is not yet a production multi-node daemon or remote transport.

## Execution flow

1. The control plane creates an allow-listed, versioned AgentCommand.
2. The node's SQLite inbox validates and commits the command.
3. NodeAgent reads accepted commands from its node-local inbox.
4. Immediately before execution, NodeAgent rechecks the command deadline, controller ID and fencing epoch, and current desired workload generation.
5. The runtime adapter performs the operation.
6. The agent persists a terminal acknowledgement. A runtime error is recorded as FAILED; stale authority or generation is recorded as REJECTED.

The execution boundary is deliberately separate from command acceptance. Acceptance is not execution.

## OCI runtime policy

The DockerCLIAdapter:

- Accepts only immutable local image IDs in sha256 format.
- Uses argument arrays with subprocess and never invokes a shell.
- Never pulls images; the image must already exist locally.
- Starts containers with network disabled, read-only root filesystem, all Linux capabilities dropped, no-new-privileges, a bounded PID count, and CPU/memory limits.
- Uses deterministic container names and ownership labels to avoid accidentally adopting a container belonging to another workload.
- Does not mount host paths or allow arbitrary entrypoint/command overrides.

The current runtime intentionally does not publish ports or attach external networks. Networking, secret injection, volumes, artifact distribution, and multi-runtime support require their own policy and implementation.

Environment values in the command payload are stored in the local SQLite inbox. Do not place credentials or secrets in this field. A dedicated secret-reference and secret-provider contract is required before production use.

## Delivery and failure semantics

The current NodeAgent is single-worker within one process. The inbox persists commands and acknowledgements, but this increment does not yet implement cross-process claims, lease-based recovery of in-flight work, remote delivery, or exactly-once execution. Runtime operations may be retried after a process crash; operations must therefore be designed for idempotency. RESTART is inherently not exactly-once.

## Requirements and limitations

- A Docker-compatible CLI must be installed and available to the node agent.
- The image must already be present locally and addressed by immutable image ID.
- This is a local execution adapter, not a complete cluster runtime.
- No network listener, mutual TLS, production credential store, remote node enrollment daemon, build service, or managed hosting is included in this increment.
