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
| Node identity and trust boundary | Persistent node registry; explicit PENDING/TRUSTED/REVOKED lifecycle; credential-fingerprint binding; fleet-gated signed heartbeats and terminal acknowledgements; mTLS command, heartbeat, and acknowledgement transport; persistent controller fencing, replay protection, durable command inbox/outbox, worker leases, crash recovery, acknowledgement persistence; self-hosted ECDSA CA, SPIFFE URI identity certificates, one-time hashed enrollment tokens, HTTPS CSR bootstrap transport supervised by the remote gateway, issuance, rotation, revocation/CRL, optional peer-identity enforcement, authenticated controller-lease renewal, node-side command fencing that preserves running workloads, separate-process node restart and durable inbox/fence recovery, and two independent remote node processes executing scoped workloads with signed artifact transfer, persisted acknowledgements, peer-offline continuity, controller-epoch renewal, and stale-epoch rejection | PKI, identity-bound mTLS, optional HTTPS CSR bootstrap listener, and controller-lease command fencing implemented and tested; operator token-issuance workflow, automated certificate renewal, protected CA backup/restore, coordinated CRL reload, and production credential lifecycle remain planned |
| Workload runtime and local execution | Hardened Docker CLI adapter; durable scoped command inbox and generation fencing; single-worker NodeAgent; standalone mTLS RemoteNodeAgentRuntime; controller-side RemoteTransportGateway; local runtime attachment; signed streaming OCI artifact export/import; host resource monitor publishing signed CPU-load, memory-availability, and disk-capacity observations plus Docker per-container CPU, memory, PIDs, and block-I/O counters in heartbeats | Local and remote execution plus immutable artifact distribution are integrated; host resource telemetry is available to placement, per-container counters are observable, and ephemeral writable-layer quotas are reserved and enforced by the OCI runtime; predictive per-container scheduling, hard persistent-volume quotas, remote volume management, replication, progressive rollout/rollback, service packaging, and production lifecycle management remain planned |
| Scheduling and multi-node orchestration | Deterministic capability-aware placement, trusted/ONLINE node filtering, declared CPU/memory capacity checks, serialized reservations, desired-state reservation reconstruction, signed host resource telemetry, freshness-aware CPU/memory/disk admission, ephemeral disk reservations, SQLite controller/workload leases, leader-elected reconciliation, and remote inbox routing | New placements reject stale samples, high host load, insufficient available memory, or critically low disk; per-container utilization-based placement, disk reservation/quotas, replicated multi-controller coordination, node-loss migration, and stronger cross-host recovery remain planned |
| Networking and storage | Isolated-by-default OCI workloads; node-local project bridges; provider-neutral overlay contract; encrypted internal attachable Docker Swarm project overlays; project-scoped DNS aliases; explicit loopback/all-interface ingress binding | Encrypted Docker Swarm overlay provisioning, node-agent attachment, and project-scoped Docker DNS aliases are implemented and covered by command/provider tests; a two-node operator smoke test is documented but not yet run on a live Swarm. Automated Swarm membership and recovery, alternative WireGuard provider, L7 ingress/TLS/load balancing, and detailed network policy remain planned. Node-local persistent volume contracts, generation-fenced single-writer attachment, Docker bind mounts, authenticated volume/snapshot/backup/restore APIs, SHA-256-verified portable backup import and restore to a second node provider, and node-local runtime wiring are implemented and tested. Hard per-volume quotas, encrypted storage/backups, controller-managed remote volume operations, replication, and automatic failover remain planned. |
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

Placement constraints, deterministic scheduler decisions, SQLite controller/workload leases, command idempotency, node-local command persistence, failure detection, transactional desired/actual snapshots, policy-governed drift planning, a leased at-least-once outbox, authenticated remote command/heartbeat/acknowledgement transport, signed OCI artifact distribution, and capacity-aware placement now have integrated foundations. The local runtime composes local and remote node routing. Still required: multi-node process-level lifecycle validation, robust reconnect reconciliation, replicated multi-controller coordination if multiple controllers are supported, and safe node-loss recovery once persistent storage semantics are available.

### M4 — Workload, network, and storage runtime

The OCI runtime now supports digest-pinned local execution, bounded builds, CPU/memory limits, conservative isolation defaults, healthcheck readiness, signed remote artifact distribution, and capacity-aware target selection. Local project bridges and an encrypted Docker Swarm overlay adapter with project-local DNS aliases are available. Still required: run the real multi-node connectivity acceptance test, automated Swarm membership/recovery, network policy, managed ingress/TLS/load balancing, progressive rollout/rollback, hard persistent-volume quotas, encrypted storage, remote volume management, replication, and recovery verification.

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
- PR #42 merged LocalControlPlaneRuntime attachment for the remote gateway, including trusted/ONLINE remote authorization, startup ordering, and lifecycle integration.
- PR #43 documented the remote-node integration boundary and remaining A–D work.
- PR #44 merged immutable OCI artifact archive export/import.
- PR #45 merged authenticated signed streaming OCI artifact distribution and desired-state gating on verified remote import receipts.
- PR #46 merged deterministic capacity-aware placement for trusted ONLINE nodes, with serialized CPU/memory reservations and no unsafe automatic migration.
- PR #47 merged the self-hosted node PKI foundation: identity-bound certificates, one-time hashed enrollment tokens, certificate rotation, revocation/CRL, and optional mTLS peer identity enforcement. Its exact-head CI passed 442 tests.
- PR #51 merged real two-node mTLS command routing and signed OCI artifact distribution tests; the exact-head CI passed 454 tests. The follow-up integration now also executes routed commands through each node's NodeAgent and verifies scoped generation/controller fencing; that incremental validation is pending.
- PR #54 merged authenticated controller-lease renewal and node-side command-plane fencing. Expired leases block new commands while preserving already-running workloads; exact-head CI passed 458 tests.
- Remote deployments can now build locally, transfer and verify immutable OCI artifacts on trusted ONLINE nodes, and dispatch commands. Automatic node-loss migration remains disabled pending storage and recovery semantics.

- A local build-to-deployment orchestration service is implemented on the current feature branch. It connects immutable local builds to desired-state updates, policy-governed reconciliation, and local node inbox dispatch; remote artifact distribution and rollout/rollback remain planned.

- The local control-plane HTTP API is implemented on the current feature branch: authenticated loopback health, scope/state/drift inspection, and local deployment submission. It explicitly rejects network binding and plaintext environment values; drift and state responses redact environment values. The API is not yet a remote operator gateway or a packaged production service.

- The local HTTP API now has a Python CLI client for health, scope listing, state inspection, and deployment submission. Unencrypted connections are loopback-only; bearer tokens are sourced from the environment, not process arguments. The client does not yet provide a packaged executable or a production control-plane bootstrap.

- Node-agent execution now carries project scope through reconciliation, generation validation, and OCI container identity. This closes a cross-project collision where two workloads with the same ID and generation on one node could otherwise resolve to the same container. Legacy unscoped runtime calls remain available for compatibility.

- A single-node runtime bootstrap now composes the persistent local control plane, Docker-compatible build/runtime adapters, node agent, fenced reconciliation loop, actual-state heartbeat ingestion, and loopback HTTP API. It is executable via `python -m control_plane.server`. This is a local development/runtime foundation, not cluster HA, public operator access, or a packaged OS service.

- The local OCI runtime now supports isolated-by-default workloads and opt-in per-project internal bridge networks. Workloads receive project-local network aliases, and explicit host port mappings bind only to 127.0.0.1. Cross-project networking, external egress, public ingress, gateways, and managed DNS remain unimplemented.

- An optional encrypted project secret store is integrated with the local API, CLI, deployment contract, and node agent. Secret values are Fernet-encrypted at rest, versions are retained for pinned deployments, commands carry references rather than values, and the Docker adapter uses a short-lived protected env file. The Docker daemon still retains environment metadata; external KMS, secret mounts, key rotation, and remote-node secret distribution remain planned.

## Definition of done for a capability

A capability is ready to be described as implemented only when it has a versioned contract, bounded code, observable evidence, tests for important failure behavior, and documentation that states its limitations. Until then, it remains designed, contract-ready, or planned.
