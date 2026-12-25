# Local Docker ingress relay

The local Docker runtime publishes workload TCP ports through a small AEGIS
relay container. Workloads remain attached only to their isolated per-project
network. The relay joins that network and Docker's default bridge, and exposes
only the explicitly configured host port. Its destination is fixed to the
workload's project-network alias and container port; it does not accept a
destination from clients or act as a general proxy.

The host bind address defaults to `127.0.0.1`. Set `host_ip` to `0.0.0.0` only
when the service is meant to be reachable from other machines. The relay itself
has outbound connectivity through Docker's bridge. Workload containers do not
gain that connectivity from the relay.

AEGIS builds `aegis-ingress-relay:1` locally from `deploy/ingress-relay` with
Docker pulls disabled. The `python:3.13-slim` base image must already exist in
the local Docker image store. Each relay is created from the inspected immutable
image ID, runs as an unprivileged user, and has a read-only filesystem, no Linux
capabilities, a process limit, and CPU and memory limits. Relay containers have
AEGIS ownership labels and follow the associated workload's start, stop, and
generation lifecycle.

The local relay currently supports TCP mappings. UDP mappings are rejected by
the local runtime. Other runtime adapters keep their provider-specific port
publishing behavior.

Existing workload containers created before this relay integration keep their
old direct port bindings. To migrate one, publish a new workload generation.
If its existing host port is still held by the old container, stop the old
generation first or choose an unused host port for the new generation.
