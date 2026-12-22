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

## Validation

Tests cover encrypted overlay creation/reuse, Swarm-inactive failure,
network-policy mismatch rejection, stable per-project network names, deployment
pre-provisioning, shared overlay attachment, service aliases, and explicit
loopback/all-interface ingress binding.
