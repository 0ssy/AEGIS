# AEGIS

### Self-hostable, intelligent application infrastructure platform

AEGIS is a local-first infrastructure platform for building, deploying, running, securing, observing, and recovering applications across local machines, self-managed servers, clusters, external infrastructure providers, and future AEGIS-managed compute.

AEGIS v1 is one integrated product. Distributed infrastructure, developer workflows, intelligent operations, provider integrations, and managed hosting are all part of its product scope. They are developed through engineering milestones, not split into unrelated future products.

The platform is designed to remain useful without a mandatory paid cloud provider or external AI API. Provider-specific capabilities must remain explicit; AEGIS does not claim every backend supports the same operations.

## Run AEGIS locally

The supported single-node local runtime can be started without a cloud account. Follow the [AEGIS local-first quickstart](docs/AEGIS-LOCAL-QUICKSTART.md) for prerequisites, PowerShell setup, startup, API verification and tests. Optional OIDC/browser SSO is documented in [OIDC setup](docs/OIDC-SETUP.md).

## Current status

AEGIS is actively under development. The repository contains working foundations, not yet a complete production hosting platform.

### Implemented foundations

- Local host telemetry collection, ingestion, queueing, processing, and SQLite persistence.
- Anomaly detection, incident correlation, root-cause analysis, remediation planning, approval controls, and bounded execution.
- A repository-native control plane with versioned commands, events, queries, resource ownership, desired/actual state, and deterministic drift classification.
- A transactional SQLite desired/actual state repository with independent scope revisions, optimistic concurrency checks, restart persistence, and atomic reconciliation snapshots.
- A policy-governed drift planner that turns supported missing, changed-generation, and unexpected workload drift into durable node commands; external resources remain observation-only and mutation is deny-by-default.
- A transactional SQLite command outbox with leased at-least-once delivery, idempotent node-inbox acceptance, retry backoff, and dead-letter handling.
- A leader-elected local reconciliation service loop that renews controller leases, scans persisted scopes, stages fenced commands, and dispatches through the durable outbox; stopped managed workloads can be restarted under explicit policy.
- Persistent node-fleet membership with explicit PENDING/TRUSTED/REVOKED lifecycle, capability declarations, HMAC credential-fingerprint binding, trust-gated heartbeat/acknowledgement ingestion, and stale-node liveness monitoring.
- Versioned declarative node-agent commands with a durable SQLite inbox, controller fencing, deadlines, idempotency, persisted acknowledgements, and cross-process worker leases with crash recovery.
- A local and standalone remote node-agent runtime with execution-time controller/generation checks, serialized durable SQLite command inboxes, project-scoped monotonic generation fences, SQLite-backed command claims, and a hardened Docker CLI adapter for immutable OCI images.
- Local workload networking defaults to isolation; deployments can opt into per-project internal bridge networks or encrypted Docker Swarm overlays. Managed Caddy ingress supports automatic/provided TLS, health-aware routing, and rollback-safe traffic changes; project egress can use a pinned default-deny HTTP(S) proxy with host/port allowlists.
- The local Docker runtime publishes configured TCP ports through a fixed-destination ingress relay while keeping the workload on its isolated project network. See [local ingress relay](docs/LOCAL-INGRESS-RELAY.md) for setup and runtime details.
- Scope-aware workload generation checks and OCI container identities: projects may reuse workload IDs without cross-project commands selecting or stopping the wrong container.
- A bounded local OCI build pipeline with allowed-root context validation, relative Dockerfile enforcement, network-disabled/no-pull builds, immutable image-ID verification, and durable SQLite build records with leased worker claims, crash recovery, attempt limits, and stale-worker fencing.
- A build-to-deployment service that updates only the target workload in desired state, applies policy-governed reconciliation, and dispatches to local or trusted remote node agents. Remote deployment requires signed streaming OCI artifact transfer and a matching import receipt before desired state changes. Node-side same-node generation promotion waits for OCI health; a durable progressive-rollout state machine, authenticated rollout history API, Caddy traffic-switch adapter, and post-promotion rollback logic are implemented. Production cross-node deployment still needs node-scoped actual-state identity and command-outbox integration.
- An authenticated loopback HTTP API for health, scope/state/drift inspection, and local deployment submission, with bearer-token checks, bounded JSON bodies, secret redaction, and plaintext environment-variable rejection. It is not an Internet-facing gateway.
- An optional encrypted project secret store with pinned secret versions, metadata-only API/CLI management, node-side resolution, and short-lived protected environment files. The Fernet key is supplied out-of-band; Docker daemon administrators can still inspect container environment metadata.
- A Python CLI client for API health, scope listing, state inspection, and JSON deployment submission; unencrypted HTTP is restricted to loopback and tokens are read from the environment, not command-line arguments.
- A durable developer-platform catalogue for projects, environments, and revisioned service definitions, exposed through the authenticated loopback API and CLI; service deployment delegates to the existing build/deployment/reconciliation pipeline, and plaintext environment values are rejected in definitions.
- An integrated local-first developer console at `/dashboard`, authenticated OpenAPI 3.1 contract at `/openapi.json`, expanded project/environment/service CLI lifecycle, and dependency-free Python SDK (`sdk/python`).
- Pinned local Git commit worktrees for developer builds, immutable commit validation and cleanup, per-service deployment history, cursor-based SSE status events, cross-environment service-definition promotion, and canonical SHA-256 build provenance manifests.
- A private content-addressed local OCI archive registry with durable metadata, archive size bounds, checksum verification, and authenticated metadata API/CLI; remote node distribution continues through signed mTLS artifact transfer.
- A standalone remote node runtime with a mutual-TLS command listener, persistent controller fencing/replay protection, durable local execution, signed outbound heartbeat and acknowledgement clients, bounded lifecycle, and a signed streaming OCI artifact receiver.
- A full remote-node runtime integration test that verifies authenticated heartbeat lease renewal, signed artifact import, workload execution, and durable acknowledgement delivery over mTLS.
- Authenticated controller-lease renewal and command-plane fencing: remote nodes stop accepting new commands when the lease expires, but already-running workloads continue operating during control-plane outages.
- Signed host resource telemetry (CPU load, available memory, and filesystem capacity) with freshness-aware admission checks for new workload placement.
- Per-container OCI CPU, memory, PIDs, and block-I/O counters for AEGIS-owned workloads, included in authenticated node heartbeats.
- Explicit per-workload ephemeral writable-layer quotas with disk reservations and fail-closed OCI storage-option enforcement.
- Provider-neutral project overlay networking with an encrypted internal Docker Swarm adapter, project-local service aliases, Caddy-managed ingress routes, and default-deny project egress proxy policies.
- Two-node integration tests that route authenticated commands and signed OCI artifacts to distinct remote endpoints, then execute accepted workload commands through per-node NodeAgent instances with scoped generation fencing.
- A runnable local control-plane composition with SQLite state, controller fencing, durable command inbox, scoped node agent, local build/deployment services, heartbeats, reconciliation, and the authenticated loopback API; includes bounded lifecycle/shutdown and a `python -m control_plane.server` process entry point.
- An optional controller-side mTLS remote transport gateway integrated into local runtime startup and shutdown. It routes commands through per-node remote inboxes, accepts signed heartbeat and execution-acknowledgement traffic only from trusted nodes, monitors node liveness, and distributes immutable OCI artifacts to trusted ONLINE nodes.
- A supervisor-neutral node-agent service loop that polls commands, flushes durable acknowledgements, sends scheduled heartbeats, and retries temporary heartbeat failures with bounded exponential backoff; OS-specific service packaging remains external.
- Optional OCI image healthcheck readiness gates: healthy workloads pass, starting/missing healthchecks wait without restart, and unhealthy workloads require explicit policy approval before same-generation restart.
- Mutually authenticated HTTPS command, execution-acknowledgement, and node-heartbeat channels with HMAC-signed envelopes, replay protection, persistent controller fencing, durable node-side acknowledgement retries, and per-node actual-state ingestion. Containers use network isolation, read-only root filesystems, dropped capabilities, no-new-privileges, and bounded CPU, memory, and PIDs.
- File-backed node-state persistence with a persistent registry facade. A node restored after a control-plane restart is marked offline until it reports fresh health evidence.
- HMAC-signed agent message envelopes, credential expiry/revocation checks, and bounded replay protection. An in-memory replay guard is available for tests; an optional SQLite replay guard persists nonce, message-ID, and monotonic-sequence replay state across restarts. These are protocol-level foundations, not a network server, mutual TLS deployment, or production credential-management system.
- Deterministic capacity-aware placement for new workloads across trusted ONLINE remote nodes, with capability checks, serialized CPU/memory reservations, and reservation reconstruction from desired state. Automatic node-loss migration remains disabled.
- SQLite controller epochs, workload leases, fencing, and dispatch records. A file-backed database can persist local coordination state; the default in-memory configuration is for tests and development.
- A self-hosted ECDSA node/controller certificate authority, identity-bound SPIFFE URI SANs, hashed one-time node bootstrap tokens, HTTPS CSR enrollment transport supervised by the remote gateway, short-lived certificate issuance, persistent revocation records, signed CRLs, controlled certificate rotation, and optional mTLS peer-identity/CRL enforcement. Enrollment does not itself approve node trust; token issuance remains an operator-controlled action.
- GitHub Actions compilation and unit-test workflow.

### Not yet implemented as production capabilities

- OS-specific node-agent service packaging and installation, automated certificate renewal, coordinated CRL reload, node auto-updates, and process-supervisor integration. The HTTPS CSR exchange and interactive operator bootstrap-token CLI are implemented and can be enabled on the remote gateway.
- Distributed consensus or production multi-host scheduler failover.
- Automated certificate renewal, unattended key rotation, online CRL reload, off-host restore drills/CA-key loss recovery, multi-CA federation, and managed credential lifecycle. Scheduled encrypted CA backups and replication are implemented, but operators still provision certificate files and HMAC credentials.
- Distributed durable reconciliation across multi-host control planes, consensus, and failover. Current desired/actual state persistence and controller election are local SQLite foundations.
- Remote/production build workers, remote source contexts, an OCI artifact registry, signed build provenance, SBOM/security scanning, multi-architecture builds, and production cross-node rollout wiring. The rollout state machine, history API, Caddy switch adapter, and rollback primitives exist, but the DeploymentService/state-store identity boundary still prevents full blue/green rollout of one logical workload across nodes. Remote OCI artifact distribution is implemented through authenticated signed streaming transfer; builds still run on the configured local builder.
- Live multi-node acceptance of the managed ingress and project egress proxy, automatic DNS management/HA ingress, UDP/raw-socket egress policy, automated Swarm membership and manager recovery, and alternative overlay providers. Project bridges remain node-local; the Docker Swarm overlay adapter, project-local overlay DNS aliases, Caddy ingress, and HTTP(S) egress proxy are implemented.
- Node-local persistent volumes with project-scoped IDs, generation-fenced single-writer attachment, Docker bind-mount integration, authenticated volume/snapshot/backup/restore APIs, a node-local storage administration CLI, integrity-checked portable backups, and restore onto a different node's provider. An optional XFS project-quota backend enforces hard block and inode limits on XFS mounts with prjquota/pquota. Remote signed mTLS backup replication now has a durable checkpoint coordinator, recovery-point age checks, retention handling, and a fencing-proof-gated failover state machine. Continuous block replication, application-consistent online snapshots, production source fencing/destination promotion, and live XFS/LUKS host acceptance remain open. Portable backups support optional AES-256-GCM encryption and journaled key rotation.
- Organization/user identity, multi-tenant authorization, production secret management, and tamper-evident audit storage.
- Remote build workers, remote Git provider OAuth/webhook ingestion, a multi-tenant OCI Distribution API, cryptographically signed build attestations, SBOM generation/security scanning, organization identity/RBAC, and hosted multi-user dashboard operation. The local-first developer workflow, local archive registry, pinned Git source, API/CLI/SDK, and status stream are implemented; those distributed/enterprise extensions remain unaccepted.
- External provider catalogue, marketplace, and AEGIS-operated managed hosting.

Track the infrastructure workstreams and their evidence in [docs/INFRASTRUCTURE-A-D.md](docs/INFRASTRUCTURE-A-D.md). These capabilities remain part of AEGIS v1's integrated scope. They must not be described as complete until implementation and acceptance tests demonstrate them.

## Architecture

AEGIS is organized around four logical planes:

1. **Experience plane:** dashboard, CLI, public API, SDKs, and developer/operator workflows.
2. **Control plane:** identity, projects, resource registry, desired state, policy, scheduling, deployment coordination, provider management, observability, intelligence, and audit.
3. **Execution plane:** node agents, workload runtimes, build executors, networking/storage agents, health monitors, and recovery executors.
4. **Infrastructure/provider plane:** local machines, self-managed servers, clusters, external providers, and future AEGIS-managed compute.

The initial control plane is a modular application. Distributed execution agents and explicit provider/runtime adapters form the boundaries around infrastructure operations. Components should become separate services only when measured reliability, scaling, or isolation requirements justify it.

## Existing local telemetry pipeline

```text
Python Monitoring Agent
        |
        v
Local HTTP Ingestion Server
        |
        v
SQLite Message Queue
        |
        v
Queue Worker
        |
        v
Telemetry Processor
        |
        v
SQLite Telemetry Store
```

The original telemetry and intelligence foundations remain part of the expanded platform; they are not being discarded or replaced.

## Repository layout

- `agents/` — host telemetry collection.
- `backend/` — ingestion, queueing, processing, and persistence.
- `intelligence/` — anomaly detection, incident correlation, root-cause analysis, and advisory reasoning.
- `remediation/` — remediation planning, approval, execution boundaries, and audit support.
- `control_plane/` — contracts, orchestration, node identity, persistence, placement, secure message envelopes, scheduler coordination, durable state repository, command inbox, developer project catalogue, pinned Git source provider, local artifact registry, and local node-agent runtime.
- `dashboard/` — local developer console.
- `api/` — versioned OpenAPI contract.
- `sdk/python/` — Python developer SDK.
- `tests/` — regression and subsystem tests.
- `docs/` — product definition, architecture, implementation plan, and integration boundaries.

Root-level imports for placement, secure transport, and scheduler coordination are retained as compatibility shims. New code should import these APIs from `control_plane`.

## Local development

Create and activate a virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

Start the ingestion server:

```powershell
python backend/ingestion_server.py
```

In a second terminal, start the queue worker:

```powershell
python backend/queue_worker.py
```

In a third terminal, run the monitoring agent:

```powershell
$env:AEGIS_INGESTION_URL="http://127.0.0.1:8765/telemetry"
python agents/python-agent/monitor.py
```

## Tests

Run the complete suite from the repository root:

```powershell
python -m unittest discover -v
```

The same compile and test checks run in GitHub Actions for pushes and pull requests.

## Product and engineering documentation

- [Product definition and scope](docs/product/PRODUCT_DEFINITION_v0.1.md)
- [AEGIS v1 implementation plan](docs/AEGIS-V1-IMPLEMENTATION-PLAN.md)
- [Control-plane integration and security boundaries](docs/CONTROL-PLANE-INTEGRATION.md)
- [Node-agent command contract](docs/AGENT-COMMAND-CONTRACT.md)
- [Local node-agent execution and OCI runtime](docs/NODE-AGENT-EXECUTION.md)
- [Durable desired and actual state](docs/DURABLE-STATE.md)
- [Policy-governed reconciliation](docs/POLICY-GOVERNED-RECONCILIATION.md)
- [Durable command outbox](docs/DURABLE-COMMAND-OUTBOX.md)
- [Leader-elected reconciliation service](docs/RECONCILIATION-SERVICE.md)
- [Remote node command transport](docs/REMOTE-NODE-TRANSPORT.md)
- [Developer platform](docs/DEVELOPER-PLATFORM.md)

## Non-negotiable engineering principles

- Local-first operation; no mandatory paid cloud or paid AI API.
- Running workloads should not require continuous control-plane availability.
- Resource registration, adoption, and authority are distinct.
- Intelligence cannot grant itself permission to act.
- Provider/runtime limitations must be visible.
- Existing data and supported workloads should remain exportable.
- Failure, recovery, and security behavior must be tested rather than assumed.
- No production capability is claimed without reproducible evidence.

## License

License to be determined.


### Remaining infrastructure work before the developer platform

The A–D infrastructure work is still in progress. Current limitations include:

- Remote OCI image/archive distribution and end-to-end remote deployment.
- Multi-node capacity-aware placement, workload claims, node-loss rescheduling, and reconnect reconciliation.
- Production PKI enrollment, certificate-to-node identity binding, credential rotation, and revocation distribution.
- Full compute resource accounting, runtime health supervision, and supported isolation/resource guarantees.
- Real multi-node connectivity verification, managed ingress/TLS/load balancing, network policy, controlled egress, and Swarm membership recovery.
- Non-XFS hard quotas, live XFS/LUKS host acceptance, continuous block-level replication, application-consistent online snapshots, and production fencing/destination failover verification.
- Integrated multi-node failure, security, portability, and recovery validation.

The current remote transport is an execution foundation, not a claim of production multi-host orchestration or managed hosting. See the [v1 implementation plan](docs/AEGIS-V1-IMPLEMENTATION-PLAN.md), [node fleet documentation](docs/NODE-FLEET.md), [remote node runtime](docs/REMOTE-NODE-RUNTIME.md), and [control-plane remote gateway](docs/CONTROL-PLANE-REMOTE-GATEWAY.md).
