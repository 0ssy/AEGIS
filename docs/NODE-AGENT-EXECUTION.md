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

The current NodeAgent processes one batch at a time per instance and uses SQLite-backed worker claims with expiring leases. Multiple processes sharing the same node inbox cannot claim the same unexpired command simultaneously. If a process crashes, another worker can reclaim the command after lease expiry; terminal acknowledgement is accepted only from the live claim owner.

Delivery and execution remain at-least-once. A crash after a runtime side effect but before terminal acknowledgement can cause the operation to run again after lease expiry. START and STOP are designed to be idempotent where possible; RESTART is inherently not exactly-once. The current lease is fixed for a command attempt and is not renewed during unusually long operations, so runtime operations must remain bounded below the configured claim lease or a future heartbeat/lease-renewal loop must be added.

Remote delivery, production daemon supervision, and exactly-once execution are not implemented.

## Requirements and limitations

- A Docker-compatible CLI must be installed and available to the node agent.
- The image must already be present locally and addressed by immutable image ID.
- This is a local execution adapter, not a complete cluster runtime.
- No network listener, mutual TLS, production credential store, remote node enrollment daemon, build service, or managed hosting is included in this increment.


## Heartbeat and actual-state reporting

The Docker adapter labels managed containers with their node, workload, generation, and (for newly planned workloads) project scope. Its `list_managed_workloads(node_id)` method observes only containers carrying the AEGIS ownership label and matching node identity.

`NodeAgent.build_heartbeat()` turns those observations into scoped actual-state snapshots. `send_heartbeat(sink)` sends them through the authenticated mTLS heartbeat client. The caller must schedule this method; the current node agent does not run its own background heartbeat timer or process supervisor.

The control plane merges each heartbeat by replacing only the reporting node's actual resources within each scope. Other nodes' observations are preserved. Missing workloads are removed from that node's actual state, while desired state remains unchanged. A RUNNING container is an observation, not a readiness or application-health guarantee.


## Supervised node-agent service loop

`NodeAgentService` provides a supervisor-neutral long-running loop. Each tick:

1. claims and processes a bounded batch of commands;
2. flushes persisted terminal acknowledgements through the configured sink;
3. sends a node heartbeat immediately at startup and then at the configured interval;
4. continues command polling when heartbeat delivery fails.

Heartbeat failures use bounded exponential backoff and are surfaced through an optional error callback. The service does not stop workloads or require a control-plane connection for already-running workloads. The owner supplies a stop event and should run the loop under an operating-system or container service supervisor that restarts the process after an unrecoverable process failure.

Example integration:

```python
service = NodeAgentService(
    agent=node_agent,
    heartbeat_sink=heartbeat_client.send,
    poll_interval_seconds=2,
    heartbeat_interval_seconds=15,
    capabilities=("oci",),
)
service.run_forever(stop_event)
```

The caller remains responsible for provisioning credentials/certificates, constructing the command and heartbeat clients, providing a health provider, and configuring process supervision. This service loop is not itself a Windows Service or systemd unit.


## Remote-node command concurrency and generation fencing

The SQLite command inbox serializes its shared connection with a re-entrant lock.
The HTTP command receiver and the node-agent worker can therefore accept,
claim, acknowledge, and report commands from separate runtime threads without
concurrently using the same SQLite connection unsafely.

For scoped workloads, acceptance also records the highest command generation
seen for each (project scope, workload ID) in the same SQLite transaction as
the command inbox insert. A newly delivered command with a lower generation
is rejected. The node agent uses this durable inbox generation fence by
default when no external desired-generation callback is configured. This
prevents a delayed older command from executing after a newer generation has
already been accepted, including after a node-agent process restart.

This is an accepted-command monotonicity fence, not a replacement for the
control plane's authoritative desired-state repository. It does not infer
deletions or authorize a command; controller fencing, signatures, inbox
validation, and control-plane policy remain independent requirements.
