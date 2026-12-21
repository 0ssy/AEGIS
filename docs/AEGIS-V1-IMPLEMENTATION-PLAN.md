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
| Desired/actual state | versioned state envelopes, deterministic drift reconciler, transactional SQLite snapshots, independent revisions, optimistic concurrency, restart persistence, and policy-governed drift-to-command planning/enqueue | Implemented local foundation; periodic leader-elected reconciliation, distributed outbox, and production policy storage remain planned |
| Node identity and trust boundary | node contracts, JSON persistence facade, fresh-heartbeat requirement after restart, HMAC envelope validation, development credentials, replay protection, durable versioned command inbox, and persisted acknowledgements | Implemented local foundation; production key management, mTLS, daemon lifecycle, and network transport remain planned |
| Workload runtime and local execution | durable command inbox, execution-time controller/generation checks, single-worker NodeAgent, and hardened Docker CLI adapter for preloaded immutable OCI image IDs | Implemented local execution foundation; daemon, remote delivery, cross-process claims, artifact distribution, and production lifecycle management remain planned |
| Scheduling and multi-node orchestration | deterministic capability-aware placement, in-memory per-node workload state, and SQLite controller/workload leases with fencing | Implemented local foundation; durable workload reconciliation and multi-host failover remain planned |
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

Register nodes, represent capabilities, track health, define trust transitions, and establish authenticated node-agent communication. The repository now includes a durable versioned command inbox and a local single-worker NodeAgent. The Docker CLI adapter runs only preloaded immutable OCI images with conservative container defaults. This is local execution evidence, not a production daemon or remote transport.

Acceptance evidence:

- register at least two nodes with different capabilities;
- require explicit approval before trusted health evidence;
- reject mismatched identity and revoked-node heartbeats;
- preserve node state during control-plane restarts;
- expose capability limitations rather than silently accepting unsupported workloads.

### M3 — Distributed orchestration

Placement constraints, deterministic scheduler decisions, SQLite controller/workload leases, command idempotency, node-local command persistence, failure detection, transactional desired/actual snapshots, and policy-governed drift-to-command planning/enqueue now have local foundations. Still required: make the state repository authoritative for scheduler and deployment workflows, run periodic leader-elected reconciliation, implement a transactional outbox, cross-process command claims and lease recovery, authenticated remote delivery, reconnect reconciliation, and end-to-end lifecycle coordination.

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

- The control-plane package integration, scheduler fencing, persistent node registry, and replay-protection foundation were merged into main through PR #14 after successful CI (159 tests).
- The command contract and local node-agent execution increments were consolidated in PR #17 and merged directly into main after 188 tests passed.
- PR #18 merged the durable desired/actual SQLite state repository after 197 tests passed.
- Policy-governed reconciliation and local command enqueue are being developed in the next integration increment; the complete regression suite must pass before merge.
- The source execution branch passed 188 tests; the rebased integrated PR head is undergoing its own full CI run.
- Production remote transport, multi-process execution claims, persistent desired/actual workload reconciliation, build/deploy workflows, networking, storage, identity, provider integrations, and managed hosting remain incomplete and are tracked in the milestones above.

## Definition of done for a capability

A capability is ready to be described as implemented only when it has a versioned contract, bounded code, observable evidence, tests for important failure behavior, and documentation that states its limitations. Until then, it remains designed, contract-ready, or planned.
