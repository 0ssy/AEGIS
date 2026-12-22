# Progressive rollout coordination

AEGIS provides a durable, provider-neutral rollout state machine. A rollout
persists the old and candidate generations, waits for candidate readiness,
switches traffic through an injected router, retains the old generation during
a stabilization window, and only then requests old-generation cleanup.

## Phases

`PREPARING -> WAITING_READINESS -> PROMOTING -> STABILIZING -> SUCCEEDED`

A candidate that fails readiness or becomes unhealthy after traffic promotion
enters `ROLLING_BACK`. The coordinator restores traffic to the old target,
restores the previous desired state through the supplied callback, and cleans
up the candidate. If rollback cannot be proven safe, the record becomes
`FAILED` and both generations are left for operator intervention.

## Adapter contract

The coordinator is constructed with:
- a deployment callback that places a candidate into the durable command path;
- a readiness callback returning `True` (healthy), `False` (failed), or
  `None` (not yet observed);
- an idempotent traffic switch callback that accepts a rollout ID, target node,
  and generation;
- a previous-state restoration callback;
- candidate and previous-generation cleanup callbacks.

Callbacks must be idempotent by rollout ID because the coordinator is durable
and callers may retry `advance()` after process restart. The traffic provider
must implement an atomic route update; the coordinator never guesses that
traffic changed merely because a command was dispatched.

## Safety boundaries

- The previous generation is retained until the candidate passes readiness and
  the configured stabilization interval.
- A health regression during stabilization switches traffic back before the
  candidate is stopped.
- Failure to stop the previous generation after successful promotion is
  reported as `cleanup_error`; it does not trigger a destructive rollback of
  healthy new traffic.
- Only one active rollout per project/workload is allowed.
- Stateful rollouts are rejected until volume handoff, exclusive writer
  fencing, and cross-node recovery semantics are implemented.
- Progressive rollouts require distinct source and target nodes. Same-node
  replacements use the node-agent's existing OCI health gate because the
  local runtime may retire same-node generations as soon as readiness passes.
- `LocalControlPlaneRuntime.configure_managed_rollouts()` composes the
  coordinator with the actual DeploymentService, authenticated actual-state
  health, Caddy ingress switching, desired-state restoration, and exact
  generation cleanup callbacks. The authenticated HTTP API exposes
  `POST /v1/rollouts` after this integration is configured.


## Managed cross-node deployment integration

The local runtime now provides `configure_managed_rollouts(ingress_controller)`
and exposes rollout creation through authenticated `POST /v1/rollouts`.
The runtime composes the real DeploymentService, shared desired/actual
repository, trusted-node gateway, durable RolloutStore, and ingress controller.
The API accepts the build context, logical workload ID, target generation,
workload config, readiness probe, and target node ID. The caller must publish
the managed ingress route before starting the rollout.

Example request body:

```json
{
  "scope": "project-a",
  "context_path": "/srv/aegis/builds/web",
  "dockerfile": "Dockerfile",
  "build_id": "web-v2",
  "workload_id": "web",
  "generation": 2,
  "target_node_id": "node-b",
  "readiness_probe": "oci_healthcheck",
  "config": {
    "cpu_millis": 500,
    "memory_mb": 512
  }
}
```

The controller creates a unique generation-specific instance ID while
preserving the logical workload ID. Both generations can therefore coexist in
desired state on different nodes. The remote target must be trusted and ONLINE.
The target's authenticated actual-state heartbeat must report the requested
generation as running and OCI health as healthy before ingress switches to the
candidate. The old generation remains desired throughout the stabilization
window; after success it is removed and a stop is dispatched. If readiness
fails, times out, or regresses during stabilization, ingress is restored to the
previous instance before candidate cleanup.

The default readiness deadline is 120 seconds and the default stabilization
window is 30 seconds. Both are configurable on
`configure_managed_rollouts()`. The background coordinator advances durable
rollouts after process restart. If a node is unavailable during cleanup, the
desired-state removal is retained and reconciliation retries the stop when the
trusted node returns; cleanup errors remain visible in rollout history.

Stateful workloads are rejected. Cross-node volume handoff and single-writer
fencing must be complete before stateful progressive rollout is enabled.
