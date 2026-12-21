# AEGIS Node Agent Daemon

Status: runnable self-hosted node-agent process for local OCI workloads, remote command acceptance, terminal execution acknowledgement, and caller-scheduled heartbeat delivery.

## What it runs

`python -m control_plane.node_agent_daemon --config /etc/aegis/node-agent.json` starts:

- A mutually authenticated HTTPS listener for controller-to-node commands.
- A persistent SQLite command inbox and controller fence.
- A local Docker CLI workload adapter.
- A supervised polling loop that claims and executes commands.
- Durable terminal acknowledgement delivery with retry backoff.
- Periodic signed heartbeat and actual-state reporting to the control plane.
- Graceful SIGINT/SIGTERM shutdown.

The node agent reads the highest accepted workload generation from its durable inbox and rejects older commands before execution. It also rechecks the live controller lease and generation immediately before invoking the runtime.

## Configuration and secrets

Copy `deploy/node-agent.example.json` and replace the node identity, URLs, certificate paths, database paths, and credential IDs.

The JSON file contains environment variable names, not secret values. Provide:

- `AEGIS_CONTROLLER_SECRET`: HMAC secret used to verify controller-signed commands.
- `AEGIS_NODE_SECRET`: HMAC secret used to sign node acknowledgements and heartbeats.

Each secret must contain at least 32 UTF-8 bytes. Do not commit secrets, private keys, or production certificates to the repository. Use separate controller and node credentials. Certificate issuance, enrollment, rotation, and revocation distribution are still operator-managed.

The node requires:
- A server certificate trusted by the control plane's node-client CA.
- A client certificate trusted by the control plane's API CA.
- The control-plane CA certificate to verify its server identity.
- A Docker installation and permission to manage containers.
- Writable persistent storage for the four SQLite databases.

The control plane should expose the unified `ControlPlaneAgentHTTPServer` at the configured `base_url`, with both `/v1/acknowledgements` and `/v1/heartbeats`. The node listens on its configured port for `/v1/commands`. Restrict inbound access to that port to trusted control-plane networks.

## Linux / systemd

1. Install Python 3.12+ and Docker Engine.
2. Install the AEGIS repository under `/opt/aegis`.
3. Create a dedicated `aegis` user and group; grant only the Docker permissions required by the selected deployment model.
4. Create `/etc/aegis` and `/var/lib/aegis`; place the JSON config, CA certificates, and node certificates in the config directory.
5. Create `/etc/aegis/node-agent.env` with the two secret environment variables. Restrict it to root and the service account.
6. Install `deploy/systemd/aegis-node-agent.service` into `/etc/systemd/system/`.
7. Review and adjust `User`, `Group`, `WorkingDirectory`, Python path, and storage permissions for the host.
8. Run `systemctl daemon-reload`, `systemctl enable --now aegis-node-agent`, then inspect `systemctl status aegis-node-agent` and `journalctl -u aegis-node-agent`.

The supplied unit enables restart-on-failure and basic systemd hardening. Review the Docker socket privilege implications: access to the Docker daemon is effectively host-level authority. A production deployment should use a dedicated runtime boundary or narrowly scoped executor.

## Windows

Use Task Scheduler to run the same command at startup under a dedicated service account. Set the working directory to the repository root, configure the required environment variables in the account's environment or a protected launcher, and enable restart on failure. Keep the SQLite paths on persistent local storage.

## Operational semantics

- The service polls the local command inbox; it does not require the control plane to be online for already accepted workloads to keep running.
- Terminal acknowledgements are retained locally until the control plane confirms durable receipt.
- Heartbeats are sent on the configured interval and update scoped actual state. The Docker adapter reports only AEGIS-labelled containers with a project scope.
- A stopped managed container can be restarted only when the control plane has authorized the action and the node revalidates the current controller fence and desired generation.
- The default health provider reports no host metrics. Supply a health provider through the service API if host telemetry is required.
- Workload containers currently use network isolation (`--network=none`); workload networking, volumes, build execution, rolling deployments, readiness probes, and service discovery are not implemented.
- The daemon is a runnable local node service, not a complete production installer, PKI enrollment system, or cluster manager.
