# Local OCI Build Pipeline

Status: implemented as a bounded local build adapter with durable build records. It is not a remote build service or a complete artifact registry.

## Flow

1. A caller creates a versioned `BuildRequest` with a project scope, local context path, relative Dockerfile path, and build ID.
2. `LocalOCIBuilder` resolves the context and verifies it is inside a configured allowed root.
3. The Dockerfile must exist inside the context and cannot be a symlink or path traversal.
4. The adapter invokes the configured Docker-compatible CLI with an argument array, never a shell.
5. Builds run with `--network=none` and `--pull=false`; no arbitrary build arguments are accepted.
6. The builder writes the immutable image ID to an IID file. The adapter accepts only a `sha256:<64 lowercase hex>` identity.
7. `BuildRepository` records QUEUED, RUNNING, SUCCEEDED, or FAILED state in SQLite. A successful record contains the immutable artifact ID; a failed record stores only a bounded generic error, not raw build output.

## Example

```python
from control_plane import BuildRepository, BuildRequest, BuildService, LocalOCIBuilder

repository = BuildRepository("aegis-builds.sqlite")
builder = LocalOCIBuilder(allowed_roots=("/srv/aegis/build-contexts",))
service = BuildService(repository, builder)

result = service.build(BuildRequest(
    scope="project-alpha",
    context_path="/srv/aegis/build-contexts/my-app",
    dockerfile="Dockerfile",
))
if result.status.value == "SUCCEEDED":
    immutable_artifact_id = result.artifact_id
```

The returned artifact ID can be supplied as the immutable `artifact_id` in a desired workload specification. Build records are scoped and can be queried through `BuildRepository.get()` and `BuildRepository.list()`.

## Safety boundaries

- Contexts must be local directories under operator-configured roots.
- Dockerfile paths must be relative and remain inside the selected context.
- Shell execution, arbitrary command construction, arbitrary build arguments, implicit image pulls, and build-time network access are disabled.
- Artifact identity comes from the builder's immutable image ID file, not from a mutable tag.
- Raw builder stdout/stderr is not persisted because it may contain secrets.

## Current limitations

- No remote Git contexts, remote builders, multi-architecture builds, build cache policy, build secrets, or user-defined network access.
- No signed provenance, SBOM generation, vulnerability scanning, policy attestations, or reproducible-build guarantee.
- No OCI registry, image replication, artifact garbage collection, or secure distribution to remote nodes.
- The local Docker daemon remains a privileged infrastructure dependency; this adapter is not a hostile-code sandbox.
- Build records are durable, but worker leases and automatic recovery of a process that crashes in RUNNING state are not yet implemented.
- The build pipeline is exposed as a Python service API; it is not yet wired into a public deployment API, CLI, or dashboard.
