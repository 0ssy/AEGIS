# Project networking, service discovery, and ingress

Status: local project bridge networking and an encrypted Docker Swarm overlay
provider are implemented. This is the first operational cross-node network
adapter; the provider contract allows additional implementations later.

## Network modes

- `isolated`: container network mode `none`; no workload networking.
- `project`: per-node, project-scoped internal Docker bridge. Containers in
  the same project on the same node can communicate.
- `overlay`: shared, project-scoped Docker Swarm overlay. The provider creates
  an internal, attachable overlay with encryption enabled and stable naming
  derived from the project scope.

The overlay provider requires Docker Swarm to be active on the control-plane
node and every participating node. AEGIS does not silently fall back to a
local bridge if Swarm is unavailable. The control plane provisions the
project overlay before build/deployment dispatch; node agents inspect and
attach to the same deterministic network.

## Service discovery and isolation

Containers on a project bridge or overlay receive the workload ID as a
network alias. Docker's embedded network DNS resolves that alias within the
project network. Each project scope receives a distinct internal network, so
Docker DNS and network membership do not cross project boundaries.

The overlay is encrypted and internal. It does not grant outbound Internet
access. Docker Swarm cluster formation, manager quorum, node join tokens, and
advertise addresses remain operator-managed; AEGIS does not yet bootstrap or
repair Swarm membership.

## Ingress

Port mappings are allowed only for project or overlay networking. Each
mapping accepts an explicit `host_ip`:

- omitted or `127.0.0.1`: loopback-only exposure (default);
- `0.0.0.0`: explicit all-interface exposure.

AEGIS does not bind a public address implicitly. The operator is responsible
for host firewall rules when opting into all-interface exposure.

## Remaining networking work

- TLS termination and certificate lifecycle at ingress.
- AEGIS-managed L7 routing, load balancing, health-aware traffic shifting,
  and multiple service replicas.
- Explicit network-policy rules beyond per-project internal overlays.
- Provider conformance and an alternative WireGuard-based overlay adapter.
- Automated Docker Swarm cluster initialization, join-token rotation, and
  manager recovery.
- Service discovery records beyond workload aliases, including versioned
  service endpoints and health-aware updates.

## Two-node acceptance smoke test

The repository includes `scripts/verify_overlay_network.sh`. Run it only
after AEGIS has provisioned both project overlays through deployments and the
two Docker contexts point at distinct nodes in the same active Swarm.

Preconditions:

- Two distinct Docker contexts, one for each participating node.
- Both nodes are active members of the same Docker Swarm.
- `busybox:1.36` is already present on both nodes.
- AEGIS has provisioned an overlay for each supplied project scope.
- The operator has permission to run containers on both nodes.

Example:

```bash
export AEGIS_NODE_A_CONTEXT=node-a
export AEGIS_NODE_B_CONTEXT=node-b
export AEGIS_PROJECT_A_SCOPE=project-a
export AEGIS_PROJECT_B_SCOPE=project-b
bash scripts/verify_overlay_network.sh
```

The script verifies that the contexts point to distinct Docker endpoints,
both networks have the expected AEGIS scope/ownership labels and encrypted
internal attachable Swarm settings, workload aliases resolve in both
directions across nodes, and aliases from one project cannot be reached from
the other project's overlay. It removes only its temporary probe containers;
it does not delete AEGIS-managed networks or volumes.

Expected final output includes:

```text
PASS: cross-node overlay DNS and HTTP connectivity work in both directions.
PASS: separate project overlays isolate their workload aliases.
```

This is an operator-run acceptance check, not part of ordinary CI: hosted CI
does not provision a two-node Docker Swarm cluster. Record the output and
cluster/node versions with the release evidence.

## Validation

Tests cover encrypted overlay creation/reuse, Swarm-inactive failure,
network-policy mismatch rejection, stable per-project network names, deployment
pre-provisioning, shared overlay attachment, service aliases, and explicit
loopback/all-interface ingress binding.


## Live two-node acceptance

Run `scripts/verify_networking_acceptance.sh` from the control-plane host after
the two Docker contexts, project overlays, project-specific egress proxies,
and managed Caddy route are provisioned. The script runs the overlay isolation
probe, verifies allow-listed and default-deny egress independently on both
nodes, confirms workloads cannot bypass their proxies, optionally verifies
that a hostname resolving to a private address is blocked, and checks the
public ingress response and health endpoint over certificate-verified HTTPS.

Required environment variables:

- `AEGIS_NODE_A_CONTEXT`, `AEGIS_NODE_B_CONTEXT`
- `AEGIS_PROJECT_A_SCOPE`, `AEGIS_PROJECT_B_SCOPE`
- `AEGIS_EGRESS_ALLOWED_URL`, `AEGIS_EGRESS_DENIED_URL`
- `AEGIS_PROJECT_B_EGRESS_ALLOWED_URL`, `AEGIS_PROJECT_B_EGRESS_DENIED_URL`
- `AEGIS_INGRESS_URL`, `AEGIS_INGRESS_HEALTH_URL`,
  `AEGIS_INGRESS_EXPECTED_BODY`

Optional variables include project-specific proxy URLs,
`AEGIS_EGRESS_PRIVATE_URL`, `AEGIS_PROJECT_B_EGRESS_PRIVATE_URL`, and
`AEGIS_CURL_IMAGE`. The private-address URLs must be hostnames explicitly
allowed by the project policy but resolving to a private or loopback address;
otherwise the test only exercises ordinary default-deny behavior.
