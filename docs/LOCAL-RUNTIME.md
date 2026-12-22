# Single-node local AEGIS runtime

Status: implemented bootstrap for one local control-plane and one local OCI node. It composes existing components; it is not a multi-node cluster installer or production service package.

## Requirements

- Python 3.12 or newer.
- Docker Engine or a compatible Docker CLI endpoint available to the current user.
- A running OCI daemon.
- One or more existing directories reserved for application build contexts.
- A high-entropy API bearer token (at least 32 characters).

The runtime uses a private temporary directory under the data directory for short-lived secret env files and removes stale files older than one hour after it acquires the controller lease.

The local runtime uses file-backed SQLite databases for desired/actual state, build records, scheduler leases, and the node command inbox.

## Start on Windows PowerShell

```powershell
$env:AEGIS_NODE_ID = "dev-machine"
$env:AEGIS_API_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(48))"
$env:AEGIS_BUILD_ROOTS = "C:\\Users\\you\\Projects\\build-contexts"
# Reuse the same key generated once and stored securely; do not regenerate on restart.
$env:AEGIS_SECRET_KEY = "<persisted-fernet-key>"
$env:AEGIS_DATA_DIR = "$HOME\\.local\\share\\aegis"
python -m control_plane.server
```

## Start on Linux or macOS

```bash
export AEGIS_NODE_ID="$(hostname)"
export AEGIS_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export AEGIS_BUILD_ROOTS="$HOME/aegis-build-contexts"
# Reuse the same key generated once and stored securely; do not regenerate on restart.
export AEGIS_SECRET_KEY="<persisted-fernet-key>"
export AEGIS_DATA_DIR="$HOME/.local/share/aegis"
python -m control_plane.server
```

Generate a key once with `python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'`, then store it in a protected secret manager or secure offline backup before setting the environment variable.

When `AEGIS_SECRET_KEY` is set, the runtime enables the encrypted project secret store and wires it to the HTTP API and node agent. Generate the key once, store it in a protected secret manager or secure offline backup, and reuse it after restarts. Do not generate a new key on every server start: previously encrypted values cannot be decrypted with a different key. Without this variable, secret API routes return HTTP 503 and deployments using secret references fail closed.

Optional environment variables:

- AEGIS_API_PORT (default 8765)
- AEGIS_OCI_RUNTIME (default docker)
- AEGIS_CONTROLLER_ID (optional base name; runtime appends process and instance identifiers to prevent two local processes from sharing one controller identity)
- AEGIS_LOG_LEVEL (default INFO)

The API binds only to 127.0.0.1. The token is read from the environment and must not be committed to source control. The data directory is created with owner-only permissions where the operating system supports them.

## Use the CLI

In another terminal, set AEGIS_API_URL to http://127.0.0.1:8765 and AEGIS_API_TOKEN to the same token, then run:

```powershell
python -m control_plane.cli health
python -m control_plane.cli scopes
python -m control_plane.cli inspect project-alpha
python -m control_plane.cli deploy .\\deployment.json
```

A deployment JSON file uses the HTTP API contract described in LOCAL-CONTROL-PLANE-API.md. Build contexts must be beneath one of AEGIS_BUILD_ROOTS.

## What the bootstrap wires together

- File-backed desired/actual state, build records, controller lease, and node inbox.
- Local OCI build service and the node's Docker CLI runtime adapter.
- Policy that permits only AEGIS-owned local workloads assigned to this node.
- Fenced reconciliation loop and durable command delivery.
- Node-agent polling, terminal acknowledgement persistence, and actual-state heartbeat merging.
- Authenticated loopback HTTP API for state inspection and deployment submission.

Press Ctrl+C or send SIGTERM for graceful shutdown. The runtime stops background loops and waits for active API handlers before closing SQLite stores; an in-progress bounded image build can therefore delay shutdown.

## Important limitations

- One local node and one local controller process only. This is not a multi-node cluster or distributed high-availability control plane.
- No service manager packaging for systemd, Windows Service, launchd, or containers; an external supervisor must own process restart.
- Workload containers default to network isolation (network=none). A deployment may opt into an internal bridge network scoped to its project; workloads on that network receive a workload-name alias. Explicit host port mappings bind to 127.0.0.1 only. These networks have no direct external egress and do not provide cross-project connectivity, public ingress, DNS zones, a gateway, or traffic routing.
- No secret-reference backend. The HTTP deployment API rejects plaintext environment variables; a production secret store and runtime injection path are still required.
- No remote artifact registry/distribution, multi-node scheduling, rolling deployments, rollback, or managed hosting.
- The local API is not a remote operator gateway and must not be exposed beyond loopback.


## Optional remote-node transport attachment

The local control-plane runtime can attach a RemoteTransportGateway before
startup. The gateway shares the runtime's SQLiteStateRepository and uses the
runtime's live reconciliation lease callback. It provides mTLS command
delivery, terminal acknowledgement ingestion, heartbeat/actual-state ingestion,
fleet trust enforcement, and node liveness monitoring.

The required composition order is:

1. Construct LocalControlPlaneRuntime.
2. Create or load a persistent NodeFleet and register each remote node with
   the same HMAC credential secret provisioned on that node.
3. Explicitly approve the node. It remains ineligible for execution until its
   first accepted heartbeat establishes ONLINE health.
4. Construct a CredentialProvider for node heartbeat/acknowledgement
   credentials and a controller AgentCredential whose identity matches
   runtime.controller_id.
5. Construct RemoteTransportGateway using runtime.repository and
   runtime.reconciliation_service.current_lease as controller_lease.
6. Call runtime.attach_remote_gateway(gateway) before runtime.start().

Example wiring (certificate paths and credentials must come from the operator's
secure provisioning process):

```python
runtime = LocalControlPlaneRuntime(...)

fleet = NodeFleet(NodeStateStore(data_dir / "nodes.json"))
fleet.register(
    node_id="worker-a",
    credential_secret=node_hmac_secret,
    capabilities=worker_capabilities,
)
fleet.approve("worker-a")

gateway = RemoteTransportGateway(
    repository=runtime.repository,
    fleet=fleet,
    credentials=node_credential_provider,
    controller_credential=AgentCredential(
        runtime.controller_id, controller_key_id, controller_hmac_secret
    ),
    controller_lease=runtime.reconciliation_service.current_lease,
    data_dir=str(data_dir / "remote-transport"),
    server_cert=control_plane_server_cert,
    server_key=control_plane_server_key,
    node_client_ca=node_client_ca,
    controller_client_cert=controller_client_cert,
    controller_client_key=controller_client_key,
    remote_nodes=(
        RemoteNodeEndpoint("worker-a", "https://worker-a.example:9443", worker_server_ca),
    ),
)
runtime.attach_remote_gateway(gateway)
runtime.start()
```

The remote node's RemoteNodeAgentRuntime must use the matching controller
identity/secret, node identity/secret, certificates, and separate
acknowledgement_url and heartbeat_url values matching the gateway listeners.

The gateway can route authorized reconciliation commands to trusted, ONLINE
remote nodes. The application deployment API remains local-build-only until
remote OCI artifact distribution is implemented. Remote workloads therefore
must already have their immutable OCI image available on the target node.
This attachment does not yet provide cluster overlay networking, persistent
volumes, multi-node placement/failover, or production PKI enrollment.
