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
- `LocalControlPlaneRuntime.configure_rollouts()` composes the coordinator
  with `IngressController.switch_rollout_target`; deployment, readiness,
  desired-state restoration, and generation-cleanup callbacks remain explicit
  adapters because they depend on the deployment/reconciliation topology.
