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
| Desired/actual state | state envelopes and non-mutating drift reconciler in PR #2 | Implemented in feature branch |
| Node identity and trust boundary | node contracts, durable JSON state store, and protocol-level agent boundary | Implemented foundation; transport security remains deployment work |
| Workload runtime and remote execution | no production implementation yet | Planned |
| Scheduling and multi-node orchestration | deterministic placement, retries, reconnect handling, and a transactional SQLite coordination store with controller epochs and workload leases | Implemented local foundation; distributed failover remains planned |
| Networking and storage | no provider-neutral operational adapters yet | Planned |
| Developer platform | no complete project/build/deployment API yet | Planned |
| Provider ecosystem and managed hosting | no provider marketplace or hosted capacity | Planned |

## Engineering milestones

These milestones are development gates for the one v1 product, not separate products.

The node persistence and agent-boundary increment adds restart recovery for
node records and a fail-closed message envelope validator. The validator
requires a trusted node, matching identity fingerprint, increasing sequence,
unique message ID, supported contract version, and an injected authenticator.
It is intentionally not a socket server and does not claim mutual TLS,
cryptographic credential issuance, or remote command execution.

### M0 — Preservation and evidence

Preserve the existing repository and Kaggle evidence, classify current modules, and keep the full regression suite passing. Do not delete or rewrite experiments merely to fit the expanded architecture.

### M1 — Core contracts

Complete resource identity, ownership, desired/actual state, lifecycle events, authorization decisions, audit records, failure semantics, and API versioning. PR #1 and PR #2 are the first increments.

### M2 — Execution and node foundation

Register nodes, represent capabilities, track health, define trust transitions, and establish the boundary for authenticated node-agent communication. The current node registry is deliberately fail-closed and does not claim cryptographic transport.

Acceptance evidence:

- register at least two nodes with different capabilities;
- require explicit approval before trusted health evidence;
- reject mismatched identity and revoked-node heartbeats;
- preserve node state during control-plane restarts;
- expose capability limitations rather than silently accepting unsupported workloads.

### M3 — Distributed orchestration

Add placement constraints, scheduler decisions, node-local durable state, retries, duplicate suppression, failure detection, reconnect reconciliation, and workload lifecycle coordination.

The placement and orchestration increment implements the first local foundation. The durable scheduler increment adds SQLite transactions, expiring controller and workload leases, monotonic controller epochs, stale-controller fencing, idempotent accepted dispatch records, and crash-recovery queries for expired leases. It remains a local coordination backend and does not claim distributed consensus or multi-host production failover.

### M4 — Workload, network, and storage runtime

Add a local execution provider first, then container/runtime adapters, service discovery, network policy boundaries, persistent volume contracts, snapshots, backup, restore, and recovery verification.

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

## Definition of done for a capability

A capability is ready to be described as implemented only when it has a versioned contract, bounded code, observable evidence, tests for important failure behavior, and documentation that states its limitations. Until then, it remains designed, contract-ready, or planned.
