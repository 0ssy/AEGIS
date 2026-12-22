# Policy-Governed Reconciliation

Status: implemented as a local planning and enqueue layer that connects persisted state, deterministic drift classification, and node-local command inboxes. It does not run as a background controller loop.

## Flow

1. Load desired state, actual state, and both revisions from one SQLite snapshot.
2. Classify drift using the deterministic, non-mutating reconciler.
3. Produce a decision for each resource.
4. Keep external resources observation-only.
5. Require an explicit policy callback to authorize every mutating operation, including operations against AEGIS-owned resources. Policy exceptions fail closed.
6. Build only allow-listed AgentCommand values. The planner cannot create shell commands or arbitrary runtime payloads.
7. Before enqueue, verify the state revisions and controller fence have not changed.
8. Persist the command in the target node's inbox. The NodeAgent rechecks the controller fence, deadline, and workload generation before runtime execution.

## Current workload decisions

- MISSING: start the desired generation when the immutable OCI artifact, runtime, generation, target node, and policy authorization are present.
- CHANGED: start a new generation only when desired generation is strictly greater than actual generation. A changed spec without a generation increment is blocked.
- UNEXPECTED: propose stopping the observed generation only for AEGIS-managed or explicitly policy-authorized adopted resources. The agent refuses to stop the current or a newer desired generation.
- EXTERNAL: observation only.
- UNHEALTHY: restart the same desired generation when the runtime reports a stopped container or an unhealthy required OCI healthcheck; the agent rechecks generation and controller fencing before restarting.
- NOT_READY: wait without restarting when a required OCI healthcheck is absent, still starting, or has no healthy result. A readiness wait is not treated as a crash.
- IN_SYNC: no action.

A changed workload starts as a new generation. A stopped or healthcheck-unhealthy workload can be restarted in place after explicit policy approval. A running workload with a required but not-yet-healthy OCI healthcheck remains in a non-mutating WAIT_READINESS state. The node runtime now performs a bounded OCI healthcheck wait for a candidate generation, removes failed candidates while preserving the previous generation, and retires older same-node generations only after the candidate reports healthy. This is not yet a complete rollout controller: traffic shifting, operator-visible rollout history, post-promotion health rollback, and volume-aware cross-node rollout remain future work.

## Idempotency and stale-state protection

Command IDs and correlation IDs are deterministic for a given scope, state revision pair, resource identity, operation, and generation. Inbox fingerprints cover command identity and operation content, not refreshed delivery timestamps or trace IDs, so a retry can safely refresh its delivery deadline while returning the original persisted acknowledgement.

The enqueue stage rejects a batch if either state revision has changed since planning. The node agent performs another generation and controller-fence check at execution time. These checks reduce stale-action risk but do not replace a future cross-database transactional outbox or distributed delivery protocol.

## Policy contract

The controller accepts an explicit callback with the resource, requested operation, and drift category. The default policy denies all mutations. A policy must return the boolean value true to authorize; false, non-boolean results, or exceptions deny the action.

## Current limitations

- No periodic background reconciliation loop or leader-elected controller service.
- Enqueue is local to node inboxes; no authenticated remote delivery.
- No cross-process inbox claims or lease-based recovery of in-flight commands.
- No full rollout, health gate, rollback, or cleanup workflow.
- No multi-host consensus or distributed transactional outbox.
- Provider capabilities, authorization policy storage, and audit event persistence still require production implementations.


## Runtime observation and retry behavior

The Docker adapter reports the immutable image reference and normalized configuration as actual spec fields. Runtime-only fields (container status, running state, exit code, and timestamps) are kept separate from the desired spec comparison. The reconciler compares every desired field, including nested configuration fields, while allowing additional observed runtime fields.

A stopped but otherwise matching managed workload is classified as `UNHEALTHY`. If policy authorizes recovery, the controller issues a same-generation restart command. The node agent rechecks the current controller fence and desired generation immediately before execution. If the terminal acknowledgement is FAILED or REJECTED, the next reconciliation plan incorporates that failure evidence into command identity so a new retry command can be issued. Successful acknowledgements alone do not mark a workload healthy; a subsequent node heartbeat must report the observed running state.


## OCI application readiness

A workload may declare `readiness_probe: "oci_healthcheck"` in desired state. The command contract accepts only this allow-listed readiness type. The node agent preserves the declaration as an ownership label, and subsequent OCI inspection reports whether the image/container has a healthcheck and its current `State.Health.Status`.

- `healthy`: the readiness gate passes.
- `starting`: the workload remains NOT_READY; no restart is issued.
- `unhealthy`: the workload becomes UNHEALTHY and may be restarted only after explicit policy approval.
- No configured OCI healthcheck or missing health status: NOT_READY; no restart is issued.

Workloads without a readiness declaration retain the existing running/stopped behavior. This increment does not implement HTTP/TCP probes, startup/readiness/liveness probe separation, traffic routing, rollout gates, or automatic rollback. The healthcheck itself must be supplied by the immutable image.
