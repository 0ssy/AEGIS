# Local Application Deployment Orchestration

Status: implemented as a local build-to-desired-state-to-node-command workflow. It is not a complete distributed deployment or rollout system.

## Deployment flow

1. A caller submits a `DeploymentRequest` containing a local `BuildRequest`, workload identity, local node ID, generation, runtime config, and optional readiness contract.
2. The service verifies the target is the same node that shares the local OCI image store with the builder.
3. `BuildService` builds the application and returns an immutable image ID.
4. The service updates only the target workload in the project's desired-state envelope, preserving other workloads and using optimistic revision checks.
5. The `ReconciliationController` computes drift and applies the configured mutation policy.
6. Only the target workload's authorized command is staged in the durable outbox and delivered to the local node inbox.
7. The node agent performs its existing execution-time controller-fence, deadline, and generation checks before starting the image.

## Generation rules

- The first deployment can use any positive generation.
- A generation cannot move backwards.
- A workload configuration or readiness-contract change requires a higher generation.
- Equal generations are accepted only when the existing config/readiness declaration is unchanged and the resulting immutable artifact matches the desired spec.
- Build failure does not mutate desired state or enqueue a command.
- Policy denial leaves the new desired state recorded but does not dispatch a mutation. A later authorized reconciliation can act on that desired state.

## Example

```python
from control_plane import (
    BuildRepository, BuildService, LocalOCIBuilder, BuildRequest,
    DeploymentRequest, DeploymentService, ReconciliationController,
    SQLiteStateRepository,
)

builds = BuildService(
    BuildRepository("aegis-builds.sqlite"),
    LocalOCIBuilder(allowed_roots=("/srv/aegis/build-contexts",)),
)
state = SQLiteStateRepository("aegis-state.sqlite")
reconciliation = ReconciliationController(
    state,
    authorize=deployment_policy,
)
deployment = DeploymentService(
    build_service=builds,
    repository=state,
    reconciliation=reconciliation,
    local_node_id="node-local",
    current_controller=current_controller,
    inbox_for_node=local_inbox_for_node,
)
result = deployment.deploy(DeploymentRequest(
    build=BuildRequest(
        scope="project-alpha",
        context_path="/srv/aegis/build-contexts/my-app",
    ),
    workload_id="web",
    node_id="node-local",
    generation=1,
    config={"cpu_millis": 500, "memory_mb": 512},
    readiness_probe="oci_healthcheck",
))
```

The deployment API returns the build record, desired revision, reconciliation decision, and outbox delivery evidence. A DISPATCHED result means the node inbox accepted the command; it does not mean the application is ready. Readiness is established by a later heartbeat and OCI healthcheck observation.

## Project-scoped secret references

The encrypted secret store is enabled when the local runtime has a persistent `AEGIS_SECRET_KEY`. Create or rotate a secret through the API or CLI; the returned metadata includes a stable secret ID and version, never the value.

A workload references an exact version:

```json
{
  "secret_refs": {
    "DATABASE_PASSWORD": {
      "secret_id": "secret-id",
      "version": 2
    }
  }
}
```

- Secret values are encrypted with Fernet before SQLite persistence. The encryption key is external to the database and must be backed up separately.
- Secret references are scoped to the deployment project and pin an exact version. Rotation creates a new version; deploying the new version requires a higher workload generation.
- The deployment service validates that every referenced secret version exists in the project before starting the image build or changing desired state. The node agent resolves it again at execution time.
- Secret values are resolved on the target node immediately before container creation. They are not written to the durable command outbox or AEGIS actual-state records.
- The Docker adapter writes environment values to a short-lived owner-only env file, passes only its path to the Docker CLI, and removes the file after container creation.
- Docker still stores environment values in container metadata. A host administrator with Docker daemon access can inspect them; this mechanism is encrypted-at-rest storage plus safer local handoff, not a hardware-backed secret isolation boundary.
- Environment secret values must be single-line strings. Multiline/file-mounted secrets are not supported.
- Deleting a secret removes its versions; a later container recreation referencing a deleted version fails closed. Existing running containers are not automatically restarted.
- Secret key rotation, remote-node secret replication, external KMS integration, and secret mounts are not implemented.

## Local project networking

Workloads are network-isolated by default. The normalized deployment config accepts:

```json
{
  "network_mode": "project",
  "ports": [
    {"container_port": 8080, "host_port": 18080, "protocol": "tcp"}
  ]
}
```

- isolated (default) uses Docker network=none.
- project creates or reuses an AEGIS-owned internal bridge network unique to the node and project scope. Containers on that network receive their workload ID as a network alias.
- ports are optional, limited to 32 explicit TCP mappings, and published only on host loopback (127.0.0.1) through the managed ingress relay. UDP mappings are rejected before container side effects. Host ports must be unique per protocol in one workload declaration.
- Port mappings require network_mode=project. Public/LAN binding, arbitrary network names, host networking, privileged mode, and external network attachment are not supported.
- Project networks are persistent and are not automatically deleted when the last workload is removed.

This provides local same-project connectivity, not a complete ingress or service-networking plane.

## Security and limitations

- Local deployment only: remote nodes are rejected until immutable artifacts can be securely distributed to their OCI runtimes.
- The deployment service creates only AEGIS-owned workload resources; it never silently adopts an external or adopted resource. Adoption requires a separate explicit ownership workflow.
- Every mutating reconciliation action remains subject to the controller's explicit authorization policy.
- The node agent revalidates the controller fence and desired generation immediately before execution.
- Node-side same-node generation promotion waits for an OCI healthcheck before retiring the previous generation; failed candidates are removed while the previous generation stays running. Traffic switching, operator-visible rollout history, post-promotion rollback, and volume-aware cross-node rollout are not included.
- The API is currently a Python service interface; no public HTTP API, CLI, or dashboard workflow is included.
