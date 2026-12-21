# Local Control-Plane HTTP API

Status: implemented as a loopback-only authenticated HTTP interface over the existing control-plane services. This is a local operator API, not an Internet-facing multi-tenant gateway.

## Security boundary

- The server accepts only loopback IP addresses. It refuses 0.0.0.0, LAN addresses, and public interfaces because this server does not terminate TLS.
- Every control-plane route except GET /healthz requires a bearer token of at least 32 characters.
- Tokens are compared using a constant-time comparison.
- Request bodies are size-limited and must be JSON objects.
- The handler does not log request headers or payloads and does not expose internal exception details.
- State responses redact values under config.env.
- The deployment endpoint rejects plaintext environment variables until AEGIS has a dedicated secret-reference and secret-delivery subsystem.
- Build contexts and Dockerfiles are still validated by LocalOCIBuilder; the API does not add arbitrary shell or command execution.

Do not expose this server directly to a network. For remote nodes, use the existing mutually authenticated agent transport; a future remote operator gateway must add TLS, identity, authorization scopes, rate limits, and audit policy.

## Routes

| Method | Path | Purpose |
|---|---|---|
| GET | /healthz | Process health; no authentication |
| GET | /v1/scopes | List persisted project scopes |
| GET | /v1/scopes/{scope} | Read desired/actual state, revisions, and drift |
| POST | /v1/deployments | Build and submit a local deployment |

The deployment request accepts scope, context_path, workload_id, node_id, generation, and config. Optional fields are dockerfile, build_id, and readiness_probe.

## Encrypted project secrets

Secret endpoints are enabled only when the local runtime is started with `AEGIS_SECRET_KEY`. The key must be a Fernet key generated out-of-band and kept separately from the SQLite data directory.

Create or rotate a secret by sending a JSON object containing `scope`, `name`, and `value`. The response returns only secret metadata and a version number; the value is never returned. Listing returns metadata only. Deletion removes the secret and its stored versions.

Deployment config may refer to a pinned version:

```json
{
  "secret_refs": {
    "DATABASE_PASSWORD": {
      "secret_id": "secret-id-from-secret-put",
      "version": 1
    }
  }
}
```

Secret values are encrypted before SQLite persistence. The node agent resolves the exact project-scoped version immediately before creating a workload. Values are not put in the command outbox or AEGIS actual-state records. The Docker daemon still stores container environment values in its container metadata; administrators with access to the daemon can inspect them. This is not equivalent to an isolated hardware-backed secret facility.


The API deliberately rejects unknown fields and plaintext config.env. The deployment service continues to enforce local-node-only placement, generation monotonicity, explicit ownership, policy authorization, and controller fencing.

A successful 202 means the node inbox accepted the deployment command; it does not mean the application is healthy or receiving traffic. Inspect the scope endpoint and node observations for actual state.

## Deployment network configuration

The deployment config supports `network_mode` and `ports`:

```json
{
  "network_mode": "project",
  "ports": [
    {"container_port": 8080, "host_port": 18080, "protocol": "tcp"}
  ]
}
```

Workloads default to `network_mode: isolated` (Docker network=none). Project mode creates an AEGIS-owned internal bridge network scoped to the project and node. Optional host port mappings are bound only to 127.0.0.1. Ports are rejected unless project networking is enabled. This does not expose services to the LAN or public Internet.

## Embedding

The HTTP server is dependency-injected so the application bootstrap owns database paths, node trust, controller leases, and authorization policy:

```python
import os
from control_plane import AegisHTTPAPI

api = AegisHTTPAPI(
    repository=state_repository,
    deployment_service=deployment_service,
    bearer_token=os.environ["AEGIS_API_TOKEN"],
    host="127.0.0.1",
    port=8765,
)
try:
    api.serve_forever()
finally:
    api.server_close()
```

Generate a high-entropy token and provide it through a secret manager or protected environment. Never commit it to source control.

## CLI client

The API client is available as a Python module:

```powershell
$env:AEGIS_API_URL = "http://127.0.0.1:8765"
$env:AEGIS_API_TOKEN = "<your-token>"
python -m control_plane.cli health
python -m control_plane.cli scopes
python -m control_plane.cli inspect project-alpha
python -m control_plane.cli deploy .\\deployment.json
python -m control_plane.cli secret-put project-alpha DATABASE_PASSWORD .\\database-password.txt
python -m control_plane.cli secret-list project-alpha
python -m control_plane.cli secret-delete project-alpha <secret-id>
```

The CLI never accepts the bearer token as a command-line argument, restricts unencrypted HTTP to loopback, supports HTTPS for a future TLS gateway, URL-encodes scope names, and limits deployment request files to 64 KiB. It sends only structured JSON deployment requests; arbitrary shell commands are not supported.

## Not included yet

- No built-in process manager, executable CLI, browser dashboard, or production bootstrap profile.
- No remote operator access, TLS listener, user accounts, RBAC, per-project API scopes, rate limiting, or API key rotation.
- No secret-reference backend; plaintext environment values are intentionally blocked at this boundary.
- No remote build contexts, remote artifact distribution, multi-node deployment, traffic routing, progressive rollout, or rollback.
