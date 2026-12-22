# Multi-Node Capacity-Aware Placement

## Status

The local control-plane runtime now installs a deterministic placement scheduler
when a RemoteTransportGateway is attached. Deployment requests may use
node_id="auto" to select an eligible trusted remote node. Explicit node IDs
remain supported.

## Eligibility and resource accounting

A candidate node must:

- Be explicitly TRUSTED in NodeFleet.
- Have ONLINE health established by an authenticated heartbeat.
- Declare the OCI runtime capability.
- Have enough unreserved CPU and memory capacity.
- Satisfy any declared workload labels (the current deployment API does not
  yet expose label constraints).

Deployment CPU is derived conservatively by rounding cpu_millis up to whole
CPU cores. memory_mb is reserved directly. Reservations are serialized under
a re-entrant scheduler lock to prevent concurrent deployment requests from
overcommitting the same advertised CPU or memory capacity.

Workload reservation identities include project scope and workload ID, so
projects may reuse workload names without sharing scheduler reservations.
Existing desired workloads are scanned and reservations reconstructed when a
new scheduler is attached. New deployments use deterministic first-fit order
by stable node ID.

## Deployment lifecycle

For node_id="auto":

1. Validate desired-state generation and controller authority.
2. Restore reservations from persisted desired state.
3. Select a TRUSTED, ONLINE node with sufficient declared capacity.
4. Build the immutable OCI image locally.
5. Transfer and verify the artifact on the selected remote node.
6. Only after the matching import receipt, update desired state and dispatch
   the workload command.
7. Return the selected node in the deployment API response as target_node_id.

If no eligible node exists, the request fails before the build starts. If
artifact transfer fails, the new placement reservation is released and desired
state remains unchanged.

## Boundaries

- Capacity is based on registered node declarations and scheduler reservations,
  not yet continuously sampled CPU/memory utilization.
- Disk capacity is recorded in node capabilities but is not yet reserved by
  the placement scheduler.
- GPU, NUMA, architecture-specific runtime compatibility, topology/zone
  affinity, anti-affinity, and workload priority are not yet implemented.
- Reservations are reconstructed from the authoritative desired-state
  repository after process restart; they are not replicated across multiple
  control-plane replicas.
- A node becoming OFFLINE removes it from future placement eligibility.
  Automatic node-loss rescheduling is deliberately not enabled yet. Without
  persistent storage semantics and stronger split-brain fencing, blindly
  restarting a workload on another node could duplicate stateful side effects.
- Managed local-node capacity is not yet registered in the remote fleet, so
  automatic placement currently selects from the attached remote fleet. An
  explicit local node ID remains supported.

This is initial multi-node placement, not a claim of complete cluster failover.
