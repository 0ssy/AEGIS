# Project default-deny egress policies

AEGIS project workloads remain attached to encrypted, internal Docker Swarm
overlays. Those overlays do not provide a direct external route. When a project
needs outbound HTTP(S), AEGIS can attach one pinned, restricted egress-proxy
container to both the project overlay and Docker's outbound bridge. Workloads
receive the proxy URL as managed `HTTP_PROXY` and `HTTPS_PROXY` variables;
they cannot override those variables through plain environment values or
secret references.

## Build and pin the proxy image

Build the small standard-library-only proxy image on a host with the base image
available:

```sh
docker build -f deploy/egress-proxy/Dockerfile -t aegis-egress-proxy:1.0 .
docker image inspect --format '{{.Id}}' aegis-egress-proxy:1.0
```

Pass the returned immutable `sha256:...` image ID to
`DockerEgressProxyProvider(expected_image_id=...)`. The provider verifies the
local image ID, the AEGIS-owned internal overlay, the proxy container labels,
the project policy digest, and both network attachments. It never publishes a
host port. The proxy is attached to the project overlay and the outbound
`bridge`; workloads remain attached only to the internal overlay.

## Configure a deployment

Inject a `DockerEgressProxyProvider` into `LocalControlPlaneRuntime` or
`DeploymentService`, using the same `DockerSwarmOverlayNetworkProvider` that
creates project overlays. A workload requests a project policy as follows:

```python
config = {
    "network_mode": "overlay",
    "egress_policy": {
        "allow": [
            {"host": "api.example.com", "ports": [443]},
            {"host": "*.assets.example.net", "ports": [443, 8443]},
        ],
    },
}
```

AEGIS creates the proxy before it commits desired state or dispatches the
workload. If the proxy cannot be verified, deployment fails closed. The
provider injects the managed proxy URL into the workload environment. The
policy is project-wide: a project has one proxy policy, and a later deployment
cannot silently replace it with different rules. To change the policy, stop
the project's workloads and explicitly replace its proxy.

## Enforcement and limitations

- The default is deny. Only the configured host patterns and TCP ports pass.
- Wildcards match subdomains only; `*.example.com` does not grant the apex
  `example.com`.
- DNS is resolved by the proxy at connection time. Every returned address
  must be globally routable; loopback, private, link-local, multicast, and
  reserved destinations are rejected to reduce SSRF and DNS-rebinding risk.
- HTTPS uses CONNECT tunnelling. The proxy does not decrypt TLS, inspect SNI,
  or inspect application paths. A shared public IP may host multiple virtual
  hosts; use dedicated destination IPs for particularly sensitive allowlists.
  Plain HTTP absolute-form requests are also supported.
- UDP, arbitrary raw sockets, non-proxy-aware clients, transparent proxying,
  and private-network destinations are not supported. Do not attach workloads
  to a non-internal network to work around these limits.
- The proxy container has no Linux capabilities, a read-only root filesystem,
  no host-published port, bounded CPU/memory/PIDs, and an immutable image ID.
- The Docker bridge is an outbound interface only for the proxy. Workloads
  cannot directly reach it from the internal project overlay.
- This requires the Docker host's outbound bridge/NAT to be available. It does
  not install host firewall rules or guarantee egress behavior on an
  unaccepted Swarm topology.

Run the two-node host acceptance before enabling this in production: verify
that a workload can reach an allow-listed public endpoint through the proxy,
cannot reach an unlisted public endpoint, cannot reach RFC1918/link-local
addresses, and cannot bypass the proxy with a direct socket connection.


## Safe project-proxy cleanup

`DockerEgressProxyProvider.remove_project_proxy(scope,
confirm_no_workloads=True)` removes only the deterministic AEGIS-owned proxy
whose managed, project-scope, and component labels match. The explicit drain
confirmation is mandatory. The provider verifies that the container is gone
after removal and refuses to delete a foreign container.

The project overlay has a separate
`DockerSwarmOverlayNetworkProvider.remove_project_network(scope,
confirm_no_workloads=True)` operation. Docker refuses removal while endpoints
or services remain attached; AEGIS preserves that failure rather than
disconnecting live workloads. Remove the proxy first, then remove the overlay
only after all project workloads and services have been drained.
