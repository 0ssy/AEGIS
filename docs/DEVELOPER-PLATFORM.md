# AEGIS developer platform

This document describes the integrated local-first developer experience on top
of AEGIS infrastructure milestones A-D. It covers project lifecycle, source
pinning, build/deploy, secrets, promotion, deployment history, dashboard, API,
CLI, and Python SDK.

## Architecture

```text
Developer Console / CLI / Python SDK
              |
       Authenticated /v1 API
              |
    Project / Environment / Service catalogue
              |
      Git source pinning (optional)
              |
  Local OCI BuildService (network=none, pull=false)
              |
 Immutable OCI image ID + provenance digest
              |
       DeploymentService
              |
 Desired state -> policy -> reconciliation -> node agents
              |
      Local or trusted remote runtime
```

The developer catalogue is stored in `developer-platform.sqlite` and composed
into the existing local runtime. It does not create a parallel deployment
engine. Service deploys call the existing BuildService and DeploymentService.
The control plane remains local-first and does not require a paid cloud or
external AI service.

## Capabilities

- Projects: create, list, inspect, and delete.
- Environments: create, list, inspect, and delete within a project.
- Service definitions: create, read, revise, list, and delete, with atomic
  revision increments.
- Git source: optional local Git repository plus a full immutable commit SHA.
  The provider validates the repository is under configured build roots,
  checks out a detached temporary worktree at exactly that commit, and removes
  the worktree after the synchronous build/deployment call.
- Build constraints: local OCI builds run with network disabled and image
  pulling disabled; build contexts and Dockerfiles remain constrained by the
  existing LocalOCIBuilder.
- Deployment: stored service revisions are converted into existing
  BuildRequest/DeploymentRequest objects and sent through existing deployment
  and reconciliation services.
- Secret references: plaintext `config.env` is rejected in service
  definitions. Use the encrypted secret store and versioned `secret_refs`.
- Promotion: copy a service definition from one environment to another and
  advance the target generation so the next deploy is an update.
- Deployment history: append-only per-service records include service
  revision, build ID, status, generation, target node, immutable artifact ID,
  optional Git revision, and canonical build manifest with SHA-256 digest.
- Status streaming: authenticated Server-Sent Events (SSE) with a monotonic
  deployment ID cursor and bounded connection lifetime.
- Browser console: `/dashboard` supports project/environment creation,
  service definition publication, deployment, and history inspection.
- API contract: authenticated OpenAPI 3.1 JSON at `/openapi.json`.
- CLI: full project/environment/service catalogue lifecycle, service deploy,
  promotion, deployment history, secret management, and existing infrastructure
  commands.
- Python SDK: dependency-free package at `sdk/python`.

## Git source definition

A service may use a local build context:

```json
{
  "context_path": "C:/aegis/builds/storefront",
  "dockerfile": "Dockerfile",
  "workload_id": "web",
  "node_id": "node-local",
  "generation": 1,
  "config": {"cpu_millis": 500, "memory_mb": 512}
}
```

Or pin a local Git repository to a full commit SHA:

```json
{
  "context_path": "C:/aegis/builds/storefront",
  "source": {
    "type": "git",
    "repository": "C:/aegis/source/storefront",
    "revision": "0123456789abcdef0123456789abcdef01234567"
  },
  "dockerfile": "Dockerfile",
  "workload_id": "web",
  "node_id": "node-local",
  "generation": 1,
  "config": {"cpu_millis": 500, "memory_mb": 512}
}
```

The `revision` must be a full commit SHA; branches, tags, and abbreviated
hashes are rejected. Git repositories must be within configured build roots.
The worktree is temporary and is removed after the deployment request finishes.
This adapter does not clone arbitrary remote URLs or store Git credentials.
Webhook-triggered fetch/checkout is not enabled; CI should publish a service
revision containing a trusted, full commit SHA.

Local path builds are explicitly marked `source.pinned=false` in provenance.
Use the Git form when a source revision must be auditable.

To deploy or promote an existing registry artifact without rebuilding, include
`"artifact_id": "sha256:<64 lowercase hex characters>"` in the service
definition. The API verifies the registered archive digest and project owner;
when `artifact_admission_policy="require_sbom"` is configured, it also verifies
the attached SBOM and records the admission result in the audit chain.
Promotion copies the immutable artifact ID to the target environment.

## API

Every endpoint except `/healthz` and the static `/dashboard` document requires
the existing bearer token. The API binds to loopback for unencrypted HTTP.
Do not expose it directly to the public Internet.

| Method | Endpoint | Purpose |
|---|---|---|
| GET, POST | `/v1/projects` | List/create projects |
| GET, DELETE | `/v1/projects/{project}` | Inspect/delete project |
| GET, POST | `/v1/projects/{project}/environments` | List/create environments |
| GET, DELETE | `/v1/projects/{project}/environments/{environment}` | Inspect/delete environment |
| GET | `/v1/projects/{project}/environments/{environment}/services` | List services |
| GET, PUT, DELETE | `.../services/{service}` | Read/create/update/delete service |
| POST | `.../services/{service}/deploy` | Build and deploy stored revision |\n| POST | `.../services/{service}/rollout` | Start a configured health-gated progressive rollout |
| GET | `.../services/{service}/deployments` | Query deployment history |
| GET | `.../services/{service}/events` | Stream deployment events using SSE |
| POST | `.../services/{service}/promote` | Promote definition to another environment |
| GET | `/v1/artifacts` | List local immutable OCI artifacts |\n| GET | `/v1/artifacts/{artifact_id}` | Checksum-verify artifact metadata |\n| GET | `/openapi.json` | OpenAPI 3.1 contract |

SSE accepts `after_id` (non-negative deployment cursor) and `timeout`
(1–60 seconds). Each event has `event: deployment`, a monotonically increasing
`id`, and a JSON data payload. Reconnect with the last received ID to avoid
missing later records.

Deployment history is a control-plane record of the deployment result returned
by DeploymentService. A `DISPATCHED` result means the desired state/command
path accepted the deployment; it does not by itself mean the application is
healthy. Use actual-state inspection, rollout history, and node health for
runtime acceptance.

## CLI

Set the bearer token in the environment; do not put it in command-line
arguments:

```powershell
$env:AEGIS_API_TOKEN = "your-local-token"
aegis project-create storefront "Storefront"
aegis project-list
aegis project-get storefront
aegis environment-create storefront staging "Staging"
aegis environment-list storefront
aegis service-put storefront staging web .\service.json
aegis service-get storefront staging web
aegis service-deploy storefront staging web
aegis service-deployments storefront staging web
aegis service-promote storefront staging web production
```

Additional lifecycle commands are `project-delete`, `environment-delete`,
and `service-delete`. Existing `secret-put` and `secret-list` commands manage
encrypted environment secrets under scope
`PROJECT_ID--ENVIRONMENT_ID`.

## Dashboard

Open `http://127.0.0.1:8765/dashboard`. Paste the local API bearer token into
the page to connect. The token remains in page memory only and is not stored in
localStorage or sent in a URL. The dashboard uses the authenticated API and
does not bypass API authorization.

## Python SDK

Artifact SBOMs can be ingested and read using authenticated
`PUT`/`GET /v1/artifacts/{artifact_id}/sbom`. Accepted documents are CycloneDX
1.4–1.6 JSON and SPDX 2.2/2.3 JSON. A published SBOM is immutable and its
canonical digest is checked on reads. The CLI commands are
`aegis artifact-sbom-put <artifact-id> <document-file>` and
`aegis artifact-sbom <artifact-id>`; the SDK provides `put_sbom()` and
`sbom()`. `artifact-list --scope <project>` is required under scoped RBAC;
artifact metadata and SBOM access are checked against the owning project.
Builds also generate an SBOM from supported `requirements.txt`,
`pyproject.toml`, and `package-lock.json` manifests. Use
`aegis build --sbom-format SPDX ...` or SDK `build(..., sbom_format="SPDX")` to
select SPDX; CycloneDX is the default. The generated inventory does not inspect opaque OS layers or
dynamically downloaded dependencies. See [Workstream E acceptance matrix](WORKSTREAM-E-ACCEPTANCE.md).

Standalone local builds are available through `POST /v1/builds` with a project
`scope`, context path, optional Dockerfile, and optional idempotent build ID.
`GET /v1/builds?scope=...` and `GET /v1/builds/{build_id}` return durable build
records without exposing the host context path. CLI commands are `build`,
`build-list`, and `build-get`; the Python SDK provides `build()`, `builds()`,
and `build_record()`. Execution still uses the configured local OCI builder;
these routes do not implement a distributed worker protocol.

Install from the repository root:

```powershell
python -m pip install .\sdk\python
```

Use:

```python
import os
from aegis_sdk import AegisClient

client = AegisClient(token=os.environ["AEGIS_API_TOKEN"])
client.create_project("storefront", "Storefront")
client.create_environment("storefront", "staging", "Staging")
client.publish_service("storefront", "staging", "web", definition)
client.deploy_service("storefront", "staging", "web")
history = client.deployment_history("storefront", "staging", "web")
artifact = client.artifact("sha256:" + "a" * 64)
client.promote_service("storefront", "staging", "web", "production")
```

## Validation

Run focused tests:

```powershell
python -m unittest tests.test_developer_platform tests.test_developer_sources tests.test_developer_sdk -v
python -m unittest tests.test_cli -v
```

Run the full regression suite:

```powershell
python -m compileall -q .
python -m unittest discover -v
```

The tests cover persistence/restart, revisioning, unsafe secret rejection,
pinned Git worktree preparation/cleanup, authenticated API workflows,
promotion, append-only deployment history, SSE cursors, dashboard delivery,
OpenAPI authorization, and SDK URL/auth/error behavior.

## Boundaries that remain explicit

This is the complete local-first developer experience currently implemented
on the existing A-D foundation. It does not claim capabilities that require
additional infrastructure or trust boundaries:

- Remote build workers are not yet a distributed build execution service;
  builds execute on the configured local OCI builder.
- There is no independently operated multi-tenant OCI registry. Remote node
  artifact distribution uses the existing signed, authenticated transfer path.
- Build manifest digests are integrity identifiers, not publisher signatures.
  Provenance is copied into registry metadata; API, CLI (`aegis artifact-get`)
  and SDK artifact lookup return it after checking its digest. Local runtime
  deployment admission requires a valid registered SBOM and artifact; direct
  API instances default to disabled admission unless configured. There is no
  vulnerability scanning or signed publisher attestation.
- Git sources are local repositories under allowed build roots; remote Git
  provider OAuth/webhook ingestion and credential brokering are not enabled.
- The dashboard is a local operator/developer console, not a multi-user hosted
  SaaS UI. The local runtime now maps its single bootstrap bearer credential
  to a scoped organization-administrator principal and enforces RBAC at the
  API boundary. This is a single-principal bootstrap mode, not OIDC, MFA,
  multi-user federation, or hosted organization identity.
- Environment promotion copies a service definition, including a pinned
  artifact ID when present, and advances its target generation. A separate
  rollback endpoint and post-deployment health record are not yet implemented.
  Progressive traffic shifting still depends on the
  separately configured rollout and ingress adapters, and stateful cross-node
  rollouts remain refused by the rollout engine.
- Deployment history is durable polling/SSE over deployment records. It is not
  a general-purpose event bus or a replacement for runtime health telemetry.
- API compatibility is versioned under `/v1`; long-term deprecation policy and
  generated client SDKs for languages other than Python are not yet provided.

These boundaries are deliberate: AEGIS fails closed rather than claiming a
registry, remote builder, multi-tenant identity system, or safe cross-node
rollout that has not been operationally accepted.


## F/G/H control-plane integration increment

The local runtime now creates durable IAM, provider-catalogue, and operational
evidence databases under its protected data directory:
- `iam.sqlite`: role bindings and hash-chained authorization audit events.
- `providers.sqlite`: provider descriptors and declared capabilities.
- `operational-evidence.sqlite`: heartbeat-derived health/deployment evidence
  and evidence-linked assessments.

When an AuthorizationStore is supplied to the HTTP API, every authenticated
control-plane request is checked against a permission and resource scope.
Denied requests return HTTP 403 and the denial is written to the audit chain.
The local runtime's existing single bearer token maps to the bootstrap
`local-api` organization-administrator principal. This is intentionally a
single-user local bootstrap arrangement; it must not be presented as OIDC or
multi-tenant identity.

New authenticated endpoints:
- `GET|POST /v1/iam/roles`: list and grant scoped roles; `POST /v1/iam/roles/revoke`
  revokes a binding.
- `GET|POST /v1/iam/tokens`: list token metadata and issue a one-time API token;
  `POST /v1/iam/tokens/revoke` revokes it. Token values are never stored in
  plaintext and are returned only at issuance. These operations require
  `iam.manage`.
- `GET /v1/audit?limit=100`: audit events and hash-chain verification status.
- `GET|POST /v1/providers`: list and register provider descriptors.
- `POST /v1/intelligence/evidence`: append a typed evidence record.
- `GET /v1/intelligence/assessments?subject=...`: list persisted assessments
  without creating a new one.
- `POST /v1/intelligence/assessments`: create an assessment from recorded
  evidence. Assessments are advisory and cannot execute remediation.

The local node heartbeat path records workload health evidence per node,
deployment-state evidence per project scope, and capacity evidence derived
from CPU load, available memory and disk ratios. Capacity pressure thresholds
are explicit in each evidence record. This is not yet remote fleet-wide
telemetry or causal intelligence.

These endpoints and stores are an integration increment, not completion of
F, G or H. Human/service identity federation, tenant isolation, remote audit
retention, telemetry from every remote node and subsystem, graph-based
correlation, forecasting, policy-approved remediation, real provider
provisioning adapters, quotas, billing and production hosting operations
remain release gates in `docs/WORKSTREAMS-F-G-H.md`.


The CLI exposes the same initial workflows: `role-list`, `role-bind`,
`role-revoke`, `token-issue`, `token-list`, `token-revoke`, `audit`, `provider-list`, `provider-health`,
`provider-register`, `evidence-add`, `assess`, and `assessment-history`. Role-management commands are restricted by
the API to principals holding `iam.manage`. The bootstrap local token is
admin-scoped and must be treated as a privileged credential.


### Local provider adapter

After acquiring its controller lease, the local runtime registers an `aegis-local`
provider descriptor for its own node and exposes an in-process adapter over the
already-configured deployment service and local volume provider. The adapter can submit deployment requests,
provision volumes, create snapshots/backups, and restore backups through those
existing services. Its conformance health check reports healthy only after the
runtime has started. This is local-node integration, not a remote cloud
provider, external provisioning API, or multi-region hosting service.


The authenticated `GET /v1/providers/{provider_id}/health` endpoint and
`aegis provider-health {provider_id}` CLI command run a non-destructive
conformance check against adapters explicitly registered in the current
runtime. Catalogue-only descriptors cannot trigger arbitrary remote calls.


API credentials are stored as SHA-256 token digests, support optional bounded
expiry (60 seconds to one year), and can be revoked. The existing local
bootstrap bearer is registered as a credential for `local-api`. Issued
principal tokens authenticate as their assigned principal, after which RBAC
is evaluated for each request. This is an API-token identity layer, not a
replacement for OIDC, MFA, browser SSO, or hardware-backed service identity.
