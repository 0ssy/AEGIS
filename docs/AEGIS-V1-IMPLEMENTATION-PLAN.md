# AEGIS v1 Implementation Plan

## Purpose

AEGIS v1 is one integrated self-hostable infrastructure platform. The existing repository is preserved as the foundation: telemetry, ingestion, persistence, intelligence, remediation, tests, experiments, and documentation remain part of the product. This plan prevents the expanded vision from becoming a set of disconnected modules.

The repository should distinguish three states:

1. **Implemented and tested** — bounded behavior exists in code with evidence.
2. **Designed and contract-ready** — interfaces and acceptance criteria exist, but operational behavior is not complete.
3. **Planned** — the capability is part of v1 but still requires implementation and validation.

The project must not claim production hosting, universal provider support, secure remote execution, or autonomous recovery until the corresponding evidence exists.

## Integrated planes

```text
Experience plane
  Dashboard | CLI | Public API | SDKs | Developer and operations workflows
       |
Control plane
  Identity | Projects | Resource registry | Scheduler | Deployment | Policy
  Providers | Networking | Storage | Observability | Intelligence | Audit
       |
Execution plane
  Node agents | Workload runtime | Build executors | Network/storage agents
  Health monitors | Recovery executors
       |
Infrastructure/provider plane
  Local machines | Self-managed servers | Clusters | External providers
  AEGIS-managed compute | Storage and network infrastructure
```

The first implementation remains a modular control-plane application with explicit internal contracts and distributed-agent boundaries. Components should become independent services only when reliability, scaling, or isolation evidence requires it.

## AEGIS Core invariants

Every operation must have:

- a stable resource identity and explicit ownership;
- desired and actual state where state is applicable;
- versioned command, event, query, node, provider, deployment, and recovery contracts;
- correlation, causation, and idempotency context;
- an authorization decision independent of intelligence output;
- observable evidence for selection, execution, verification, and outcome;
- bounded failure behavior for timeout, retry, duplicate delivery, partial success, and reconnect;
- an export and recovery story appropriate to the data domain.

Registration does not imply adoption. Adoption does not imply unlimited control. External resources remain observation-only unless authority is explicitly delegated.

## Current implementation map

| v1 domain | Current repository evidence | Status |
| --- | --- | --- |
| Telemetry and ingestion | `agents/`, `backend/`, telemetry tests | Implemented foundation |
| Intelligence | anomaly detection, incident correlation, root-cause analysis, advisory AI | Implemented foundation; AI remains advisory |
| Controlled remediation | approval controller, allow-listed execution, audit checks | Implemented foundation |
| Control-plane composition | `control_plane/orchestrator.py` and lifecycle events | Implemented foundation |
| Trace and idempotency context | versioned contracts in PR #1 | Implemented in feature branch |
| Desired/actual state | versioned state envelopes, deterministic drift reconciler, transactional SQLite snapshots, independent revisions, optimistic concurrency, restart persistence, policy-governed drift-to-command planning, leased command outbox, and leader-elected local reconciliation service | Implemented local foundation; production policy storage and multi-host coordination remain planned |
| Node identity and trust boundary | Persistent node registry; explicit PENDING/TRUSTED/REVOKED lifecycle; credential-fingerprint binding; fleet-gated signed heartbeats and terminal acknowledgements; mTLS command, heartbeat, and acknowledgement transport; persistent controller fencing, replay protection, durable command inbox/outbox, worker leases, crash recovery, and acknowledgement persistence | Integrated remote transport foundation; production PKI enrollment and certificate-to-node identity binding, credential rotation/revocation distribution, protected credential storage, and automated enrollment remain planned |
| Workload runtime and local execution | hardened Docker CLI adapter; durable command inbox with serialized SQLite access and scoped monotonic generation fencing; single-worker NodeAgent; standalone mTLS RemoteNodeAgentRuntime; controller-side RemoteTransportGateway; local runtime attachment and trusted/ONLINE remote routing | Local and remote-node execution compositions are integrated; remote OCI artifact distribution, cluster-wide placement/failover, daemon/service packaging, cross-process claims across multiple control-plane replicas, and production lifecycle management remain planned |
| Scheduling and multi-node orchestration | deterministic capability-aware placement, SQLite controller/workload leases with fencing, durable desired/actual state, leader-elected reconciliation, and remote inbox routing through the attached gateway | Local scheduler and remote command routing are integrated; authoritative multi-node capacity placement, durable cross-node workload claims, node-loss rescheduling, reconnect reconciliation, and multi-host failover remain planned |
| Networking and storage | no provider-neutral operational adapters yet | Planned |
| Developer platform | no complete project/build/deployment API yet | Planned |
| Provider ecosystem and managed hosting | no provider marketplace or hosted capacity | Planned |

## Engineering milestones

These milestones are development gates for the one v1 product, not separate products.

### M0 — Preservation and evidence

Preserve the existing repository and Kaggle evidence, classify current modules, and keep the full regression suite passing. Do not delete or rewrite experiments merely to fit the expanded architecture.

### M1 — Core contracts

Complete resource identity, ownership, desired/actual state, lifecycle events, authorization decisions, audit records, failure semantics, and API versioning. PR #1 and PR #2 are the first increments.

### M2 — Execution and node foundation

Register nodes, represent capabilities, track health, define trust transitions, and establish authenticated node-agent communication. The repository now includes a durable versioned command inbox, a project-scope-aware local NodeAgent, a supervised node-agent service loop, and a runnable `LocalControlPlaneRuntime` composition. The local bootstrap wires SQLite state, controller fencing, command delivery, local OCI build/deployment, heartbeats, reconciliation, and an authenticated loopback API behind `python -m control_plane.server`. This is a tested single-node local runtime, not a production daemon fleet, multi-host consensus system, or remote artifact distribution service.

Acceptance evidence:

- register at least two nodes with different capabilities;
- require explicit approval before trusted health evidence;
- reject mismatched identity and revoked-node heartbeats;
- preserve node state during control-plane restarts;
- expose capability limitations rather than silently accepting unsupported workloads.

### M3 — Distributed orchestration

Placement constraints, deterministic scheduler decisions, SQLite controller/workload leases, command idempotency, node-local command persistence, failure detection, transactional desired/actual snapshots, policy-governed drift planning, and a leased at-least-once SQLite command outbox now have local foundations. The local runtime now makes the SQLite state repository authoritative for its single-node deployment workflow and runs periodic leader-elected reconciliation with local command delivery and heartbeat ingestion. Still required: multi-host durable coordination/consensus, production cross-process failover validation, remote node lifecycle integration, reconnect reconciliation across hosts, and end-to-end multi-node failure recovery.

### M4 — Workload, network, and storage runtime

The first local execution adapter now exists for preloaded digest-pinned OCI images. Still required: artifact build/distribution, deployment lifecycle and rollout/rollback, runtime health supervision, service discovery, network policy and ingress, persistent volume contracts, snapshots, backup, restore, and recovery verification.

### M5 — Developer platform

Add projects, environments, application/service models, reproducible builds, artifacts, configuration, secret boundaries, deployments, rollouts, rollback, CLI, API, SDK, and dashboard workflows.

### M6 — Intelligence integration

Connect telemetry and resource state to dependency intelligence, capacity forecasting, deployment risk, scheduling evidence, remediation planning, verification, and operational memory. Intelligence never grants authority.

### M7 — Security and reliability

Implement user identity, organization/project boundaries, policy evaluation, node authentication, credential rotation/revocation, secret isolation, artifact verification, tamper-evident audit, fault injection, backup, migration, and recovery tests.

### M8 — Providers and managed infrastructure

Implement provider contracts, local/self-managed adapters, external integrations, capability discovery, usage/cost ingestion, conformance tests, and eventually the AEGIS-operated provider. Managed hosting requires real compute, isolation, support, security operations, and accounting; local tests are not evidence of a hosted service.

### M9 — Integrated release validation

Prove the developer-to-infrastructure lifecycle across single-node and multi-node environments, node/control-plane outages, failed deployments, persistent storage, network isolation, credential revocation, provider outage, intelligence provenance, remediation authorization, portability, and resource accounting.

## Required acceptance tests

The release suite must eventually include:

- single-node deployment;
- multi-node deployment;
- node disconnection and safe reconnection;
- control-plane outage with declared workload continuity;
- failed deployment preserving the last known-good release;
- persistent data across restart/rescheduling;
- network isolation and service discovery;
- revoked credentials losing authority;
- provider outage isolation;
- evidence-backed intelligence investigation;
- authorized remediation with independent recovery verification;
- export/import portability;
- attributable usage and capacity accounting.

Partial failures are first-class tests: interrupted builds, exhausted disks, expired credentials, corrupted messages, partitions, unavailable storage, and concurrent operations.

## Non-negotiable boundaries

- No mandatory paid cloud path.
- No mandatory external AI API.
- No unrestricted AI authority.
- No control-plane dependency for every already-running workload operation.
- No vendor lock-in by design.
- No universal abstraction that hides provider limitations.
- No uncontrolled microservice proliferation.
- No unverified automated recovery.
- No hidden resource ownership.
- No security trade-off disguised as developer convenience.

## Current engineering gate

- PR #14 merged the control-plane package, scheduler fencing, persistent node registry, and replay protection after 159 tests passed.
- PR #17 merged durable node commands and local OCI execution after 188 tests passed.
- PR #18 merged the transactional desired/actual state repository after 197 tests passed.
- PR #19 merged policy-governed drift planning and local command enqueue after 209 tests passed.
- PR #20 merged the transactional leased outbox and at-least-once delivery after 222 tests passed.
- PR #21 merged cross-process node inbox claims and crash recovery after 226 tests passed.
- PR #22 merged the leader-elected reconciliation service after 229 tests passed.
- PR #23 merged mTLS remote command transport after 240 tests passed.
- PR #24 merged durable remote execution acknowledgements after 251 tests passed.
- PR #25 merged authenticated node heartbeats, per-node actual-state ingestion, desired-field comparison, stopped/unhealthy workload recovery, and the supervisor-neutral node-agent service loop after 271 tests passed.
- PR #27 hardened node-agent service interval and callback validation after 272 tests passed.
- OCI application readiness gates using immutable-image healthchecks are implemented on the current feature branch; required healthchecks distinguish READY, NOT_READY, and UNHEALTHY, and a starting/missing healthcheck never triggers an automatic restart. Final validation is pending.

- PR #28 merged OCI image-healthcheck readiness gates after 279 tests passed.
- PR #29 merged the bounded local OCI build pipeline, immutable artifact IDs, and durable SQLite build records after 290 tests passed.
- Durable build worker leases, expired-lease recovery, bounded attempts, and stale-worker fencing are implemented on the current feature branch; the recovery worker still requires external process supervision.

- PR #30 merged leased local build workers, bounded retries, legacy in-flight record migration, and stale-worker fencing after 299 tests passed.

- PR #36 merged the supervised single-node local runtime composition after its exact-head CI passed.
- PR #39 merged persistent node-fleet membership, explicit trust approval/revocation, credential-fingerprint checks, trust-gated heartbeat ingestion, and stale-node monitoring.
- PR #40 merged serialized node-inbox access, project-scoped monotonic command-generation fencing, and the standalone mTLS RemoteNodeAgentRuntime. Its exact PR-head CI passed.
- PR #41 merged the controller-side mTLS RemoteTransportGateway, per-node RemoteNodeInbox routing, trust-gated heartbeat and acknowledgement ingestion, and node liveness monitoring. Its exact PR-head CI passed.
- PR #42 merged LocalControlPlaneRuntime attachment for the remote gateway, including trusted/ONLINE remote authorization, startup ordering, and lifecycle integration. Its exact PR-head CI passed.
- Remote nodes can now participate in authenticated command transport and reconciliation when their images are already present. Remote image/archive distribution and full multi-node deployment are not implemented yet.

- A local build-to-deployment orchestration service is implemented on the current feature branch. It connects immutable local builds to desired-state updates, policy-governed reconciliation, and local node inbox dispatch; remote artifact distribution and rollout/rollback remain planned.

- The local control-plane HTTP API is implemented on the current feature branch: authenticated loopback health, scope/state/drift inspection, and local deployment submission. It explicitly rejects network binding and plaintext environment values; drift and state responses redact environment values. The API is not yet a remote operator gateway or a packaged production service.

- The local HTTP API now has a Python CLI client for health, scope listing, state inspection, and deployment submission. Unencrypted connections are loopback-only; bearer tokens are sourced from the environment, not process arguments. The client does not yet provide a packaged executable or a production control-plane bootstrap.

- Node-agent execution now carries project scope through reconciliation, generation validation, and OCI container identity. This closes a cross-project collision where two workloads with the same ID and generation on one node could otherwise resolve to the same container. Legacy unscoped runtime calls remain available for compatibility.

- A single-node runtime bootstrap now composes the persistent local control plane, Docker-compatible build/runtime adapters, node agent, fenced reconciliation loop, actual-state heartbeat ingestion, and loopback HTTP API. It is executable via `python -m control_plane.server`. This is a local development/runtime foundation, not cluster HA, public operator access, or a packaged OS service.

- The local OCI runtime now supports isolated-by-default workloads and opt-in per-project internal bridge networks. Workloads receive project-local network aliases, and explicit host port mappings bind only to 127.0.0.1. Cross-project networking, external egress, public ingress, gateways, and managed DNS remain unimplemented.

- An optional encrypted project secret store is integrated with the local API, CLI, deployment contract, and node agent. Secret values are Fernet-encrypted at rest, versions are retained for pinned deployments, commands carry references rather than values, and the Docker adapter uses a short-lived protected env file. The Docker daemon still retains environment metadata; external KMS, secret mounts, key rotation, and remote-node secret distribution remain planned.

## Definition of done for a capability

A capability is ready to be described as implemented only when it has a versioned contract, bounded code, observable evidence, tests for important failure behavior, and documentation that states its limitations. Until then, it remains designed, contract-ready, or planned.
