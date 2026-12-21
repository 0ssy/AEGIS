# Single-node local runtime

## Scope

`LocalControlPlaneRuntime` composes the existing AEGIS local foundations into one runnable process:

- SQLite desired/actual state repository and durable scheduler/controller lease.
- Durable local node-agent command inbox and project-scoped workload generation resolver.
- Local OCI build and policy-governed deployment services.
- Node-agent command polling, acknowledgement persistence, and heartbeat reporting.
- Periodic desired/actual reconciliation.
- Authenticated HTTP API bound exclusively to `127.0.0.1`.

This is a single-node development/self-hosting foundation. It is not multi-host consensus, a public gateway, production PKI, a service manager, or a hosted AEGIS service.

## Requirements

- Python 3.12 or later.
- Docker CLI and a working local OCI engine for actual image builds and workload execution.
- A directory containing permitted build contexts.
- A bearer token with at least 32 characters. Use a randomly generated high-entropy value; do not commit it.

## Configure and run

PowerShell:

```powershell
$env:AEGIS_NODE_ID = "dev-node-1"
$env:AEGIS_API_TOKEN = "<generate-a-random-token-of-at-least-32-characters>"
$env:AEGIS_BUILD_ROOTS = "C:\Users\you\Projects"
$env:AEGIS_DATA_DIR = "$HOME\.local\share\aegis"
$env:AEGIS_API_PORT = "8765"

python -m control_plane.server
```

The process starts the local node agent, reconciliation loop, and loopback API. It handles Ctrl+C and SIGTERM with bounded thread shutdown. The API is not exposed to LAN or the public Internet; do not reverse-proxy it without a separately designed authenticated TLS gateway and authorization model.

## Python API

For embedded/test use:

```python
from control_plane import LocalControlPlaneRuntime

runtime = LocalControlPlaneRuntime(
    data_dir="./.aegis",
    node_id="dev-node-1",
    build_roots=("./projects",),
    api_token="replace-with-a-high-entropy-token-of-32-chars-minimum",
)

try:
    runtime.start()
    print("Local API:", runtime.address)
    runtime.wait()
finally:
    runtime.close()
```

`start()` is idempotent. `close()` is idempotent and closes the API server, stops background loops, and closes SQLite repositories. A closed runtime cannot be restarted; construct a new instance instead.

## Local API and CLI

The HTTP API and Python CLI are documented separately in [Local control-plane API](LOCAL-CONTROL-PLANE-API.md).

Set the token in the environment before using the CLI:

```powershell
$env:AEGIS_API_TOKEN = "<same-token-used-by-server>"
python -m control_plane.cli --base-url http://127.0.0.1:8765 health
python -m control_plane.cli --base-url http://127.0.0.1:8765 scopes
```

## Safety boundaries and limitations

- The HTTP API binds only to loopback and requires bearer authentication.
- Build contexts are constrained to explicitly configured roots.
- Node commands are fenced by controller epoch, deadline, workload generation, and project scope.
- The single-node composition rejects command delivery for any node other than its configured local node.
- The runtime does not provision Docker, certificates, node identities, secrets, or OS services.
- Remote nodes, multi-host scheduler consensus, remote image distribution, production credential lifecycle, multi-tenant RBAC, and public ingress are not implemented by this bootstrap.
- A local SQLite database is not a substitute for replicated control-plane storage or high availability.

## Verification

Run the full repository suite:

```powershell
python -m compileall -q .
python -m unittest discover -v
```

The integration tests use fake build/runtime adapters for deterministic tests; they do not prove compatibility with every Docker/OCI engine or production host configuration.
