# AEGIS developer platform foundation

This milestone adds the first durable developer-facing resource layer to the existing AEGIS control plane. It is integrated with the current build, deployment, secret, state, and node-agent services.

## Implemented

- Durable SQLite project records with stable project identifiers.
- Project environments, stored beneath a project with independent identifiers.
- Versioned service definitions scoped to a project environment.
- Authenticated loopback API operations to create, list, inspect, update, and delete projects, environments, and service definitions.
- A service deployment endpoint that converts a stored service definition into the existing BuildRequest and DeploymentRequest contracts and calls the existing DeploymentService. It does not create a second deployment engine.
- CLI commands for project and environment creation/listing, service definition publication, and deployment.
- SQLite persistence across runtime restarts.
- Service definitions reject plaintext config.env; sensitive values must use the existing encrypted project secret store and versioned secret_refs.
- The API inherits existing bearer-token authentication, loopback-only binding, request-size bounds, no-store response headers, and generic error handling.

## Resource model

    Project
      └── Environment
            └── Service definition (revisioned)
                  └── DeploymentService
                        ├── BuildService / immutable OCI artifact
                        ├── desired-state repository
                        ├── policy-governed reconciliation
                        └── local or trusted remote node agent

The stable environment scope used by existing secret and deployment contracts is PROJECT_ID--ENVIRONMENT_ID. For example, project storefront and environment staging use storefront--staging. Create and rotate environment secrets with that scope:

```powershell
aegis secret-put storefront--staging DATABASE_URL .\database-url.txt
aegis secret-list storefront--staging
```

A service definition contains a local build context, relative Dockerfile, workload identity, target node, generation, runtime resource configuration, and optional versioned secret references. The context path is validated by LocalOCIBuilder against AEGIS_BUILD_ROOTS when the build runs.

Example service.json:

```json
{
  "context_path": "C:/aegis/builds/storefront",
  "dockerfile": "Dockerfile",
  "workload_id": "web",
  "node_id": "node-local",
  "generation": 1,
  "config": {
    "cpu_millis": 500,
    "memory_mb": 512,
    "secret_refs": {
      "DATABASE_URL": {"secret_id": "replace-with-secret-id", "version": 1}
    }
  }
}
```

## API

All endpoints require the existing Authorization: Bearer header.

| Method | Endpoint | Purpose |
|---|---|---|
| POST | /v1/projects | Create a project |
| GET | /v1/projects | List projects |
| GET, DELETE | /v1/projects/{project} | Inspect or delete a project |
| POST, GET | /v1/projects/{project}/environments | Create/list environments |
| GET, DELETE | /v1/projects/{project}/environments/{environment} | Inspect/delete an environment |
| GET | /v1/projects/{project}/environments/{environment}/services | List service definitions |
| GET, PUT, DELETE | /v1/projects/{project}/environments/{environment}/services/{service} | Inspect, publish/update, or delete a service |
| POST | /v1/projects/{project}/environments/{environment}/services/{service}/deploy | Build and deploy the stored service revision |

Project creation body:

```json
{"project_id":"storefront","name":"Storefront","description":"Example application"}
```

Service publication uses the JSON service definition shown above. PUT is an upsert: each successful update increments the service revision. Deploy returns HTTP 202 after the existing deployment service accepts and processes the request; inspect desired/actual state and rollout history for execution status.

## CLI

```powershell
aegis project-create storefront "Storefront"
aegis project-list
aegis environment-create storefront staging "Staging"
aegis environment-list storefront
aegis service-put storefront staging web .\service.json
aegis service-deploy storefront staging web
```

The CLI reads AEGIS_API_TOKEN from the environment, never from command-line arguments. HTTP remains restricted to loopback; use HTTPS for any separately configured secure API deployment.

## Validation

```powershell
python -m unittest tests.test_developer_platform -v
python -m compileall -q .
python -m unittest discover -v
```

Tests cover SQLite restart persistence, duplicate and missing-parent handling, revision increments, unsafe service definition rejection, authentication, project/environment/service API flow, and delegation into the existing deployment service.

## Explicit limitations and next work

This is the developer-platform foundation, not the finished E milestone. Remaining E work includes:

- Git source-provider integration and webhook-driven source revisions.
- Reproducible build manifests, dependency/cache policy, build logs and provenance/SBOM integration.
- A remote build-worker contract and production artifact registry/distribution.
- Environment configuration versioning beyond service definitions and encrypted secret references.
- Deployment history as a first-class developer resource, deployment status streaming, and environment promotion workflows.
- Complete public API lifecycle/versioning, generated OpenAPI contract, SDKs, packaged CLI distribution, and compatibility guarantees.
- Dashboard and interactive developer experience.
- Rolling deployments and rollback are available through existing rollout primitives only when required ingress, node, and health adapters are configured; this milestone does not claim those prerequisites are automatic.

The catalogue is local SQLite state, not a multi-controller, multi-tenant project database. Authentication is the existing single bearer token, not organization identity or RBAC. Do not expose this API directly to the public Internet. AEGIS remains local-first and does not require a paid cloud, hosted registry, or external AI service.
