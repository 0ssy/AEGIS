# AEGIS Product Definition & Scope v0.1

This document records the product direction defined in `AEGIS_Product_Definition_and_Scope_v0.1.pdf`. The PDF remains the authoritative direction-setting artifact; this Markdown copy makes the direction searchable and reviewable in the repository.

## Product statement

AEGIS is a self-hostable, portable and intelligent application infrastructure platform for building, deploying, running, securing, observing and recovering applications across local machines, self-managed infrastructure and optional future AEGIS-managed environments.

AEGIS coordinates proven infrastructure foundations instead of recreating every cloud service. Core operation must not require a paid cloud provider or paid AI API.

## Operating modes

- **Self-managed AEGIS:** operated by the user on local machines, home-lab equipment, private servers or on-premises infrastructure.
- **AEGIS-managed infrastructure:** a future capability requiring dedicated compute and operational resources; it is not assumed to exist in the initial self-hosted deliverable.

External providers are optional adapters, not mandatory dependencies.

## Product scope

The intended scope includes developer experience, a control plane, an execution plane, build and deployment, networking, data and storage integration, security, observability, resource and cost visibility, intelligence, and replaceable infrastructure adapters.

The initial product does not attempt to build a new operating system, hypervisor, database engine, container standard or cryptographic primitive; recreate every managed cloud service; require paid infrastructure or AI; provide unbacked managed hosting claims; allow AI to bypass authorization; or support every provider and runtime immediately.

## Architectural direction

AEGIS is organized around four boundaries:

1. **Experience layer:** dashboard, CLI, API and SDKs. It presents operations but does not directly control machines.
2. **Control plane:** identity, projects, desired state, policy, scheduling, orchestration, deployment coordination, resource inventory and event coordination.
3. **Execution plane:** node agents and runtime components that build, start, stop, monitor and report on workloads.
4. **Infrastructure layer:** local machines, self-managed servers, storage, networks, runtimes and optional provider-backed resources.

Running workloads must not depend on the control plane remaining available. Node agents must retain minimum safe local state, tolerate temporary disconnection, and reconcile idempotently when they reconnect.

## Ownership model

AEGIS distinguishes:

- **AEGIS-created:** AEGIS owns desired configuration and lifecycle within the declared boundary.
- **AEGIS-adopted:** AEGIS manages only explicitly delegated capabilities.
- **Externally managed:** AEGIS may observe permitted information but must not silently change configuration.

Registration does not imply adoption, and adoption does not imply unlimited authority. Permissions must be explicit and auditable.

## Initial architecture foundation

The AEGIS Core must define and test:

- stable resource identity, type, ownership and lifecycle;
- desired state versus actual state;
- validated commands with actor, target, authorization and idempotency context;
- versioned events with correlation and causation identifiers;
- query contracts for resource state and operational history;
- authorization for observation, adoption, change, execution and recovery;
- node registration, trust, credentials, revocation and secure communication;
- safe reconciliation and drift handling;
- timeout, retry, duplicate delivery, partial failure and offline behavior.

## Current repository readiness

### Implemented and verified

- Existing telemetry collection, ingestion, queueing and storage foundations preserved.
- Existing anomaly detection, incident correlation, root-cause analysis, remediation, approval and execution modules preserved.
- Repository-native `control_plane` package with versioned `Command`, `Event`, `Query`, `ResourceRef`, `Ownership` and lifecycle contracts.
- Control-plane orchestration through Observe, Normalize, Detect, Investigate, Decide, Plan and Remember, with explicit authorization/action delegation.
- Optional advisory-only AI integration with deterministic fallback and no authority to approve or execute remediation.
- Tests for contract identifiers, AI fallback, lifecycle orchestration and no-incident behavior.
- Dependency declaration and integration documentation.

### Not yet complete and deliberately not claimed as complete

- Desired-state and actual-state persistence plus drift reconciliation.
- Correlation and causation identifiers, idempotency keys and duplicate-command handling in the public envelopes.
- Execution-plane/node-agent boundary, node registration, trust, credential rotation and revocation.
- Offline operation policy and workload continuity during control-plane outages.
- Deployment artifacts, rollout, rollback and post-deployment verification.
- Service discovery, networking, storage, backups, quotas, budgets and cost visibility.
- Identity, multi-user authorization, secrets isolation and production audit storage.
- Export/import portability for workload definitions, data and artifacts.
- Failure-injection tests for outages, disconnections, duplicate commands, interrupted deployments and failed recovery.
- Dashboard, stable public API and SDKs.

## Definition of initial success

The foundation is ready to guide the next implementation phase when each missing item above has a documented contract, a safe local implementation or adapter boundary, and automated failure-oriented tests. The project should publish measured behavior rather than aspirational reliability claims.

## Non-negotiable principles

Local-first operation, control-plane independence, explicit hybrid ownership, portability, modularity, honest abstractions, security by default, recoverability, observable operations and operational simplicity.

## Relationship to the implementation

This document extends the existing repository; it does not replace the current code or history. The present code is the first control-plane and intelligence integration slice. The next engineering increments should strengthen the AEGIS Core contracts and execution-plane boundary before adding broad provider integrations or claiming managed hosting.
