# Managed ingress and traffic switching

AEGIS uses a provider-neutral ingress route store and a Caddy adapter. Route
changes are persisted with compare-and-swap versions and append-only events.
The Caddy adapter renders one site block per hostname, uses Caddy automatic
HTTPS when `tls_mode="automatic"`, supports operator-provided certificate/key
pairs, and configures active upstream health checks.

## Configure a route

```python
from control_plane.ingress import (
    CaddyIngressProvider, IngressController, IngressRoute, IngressRouteStore,
)

store = IngressRouteStore("/var/lib/aegis/ingress.sqlite")
provider = CaddyIngressProvider("/etc/caddy/aegis.Caddyfile")
ingress = IngressController(
    store, provider,
    endpoint_resolver=resolve_workload_endpoint,
)
ingress.publish(IngressRoute(
    scope="project-alpha",
    workload_id="web",
    hostname="web.example.com",
    target_node_id="worker-a",
    target_generation=1,
    upstream_host="10.20.0.12",
    upstream_port=8080,
    tls_mode="automatic",
))
```

Caddy must already be installed and running with its local admin API enabled.
Automatic TLS requires public DNS to resolve to the ingress host and inbound
HTTP/HTTPS reachability for ACME validation. For private deployments, use
`tls_mode="provided"` with absolute certificate and owner-only private-key
paths. A route with no healthy upstream fails closed rather than routing to an
unhealthy workload.

## Rollout integration

Pass `IngressController.switch_rollout_target` as the traffic-switch callback
to `RolloutCoordinator`. It resolves the target node/generation to an
upstream address, persists the route update, reloads Caddy, and reverts the
route if the provider reload fails. This makes the traffic switch idempotent
using the rollout ID.

## Operational boundary

The ingress controller does not provision DNS records, install Caddy, open
host firewalls, or issue private PKI certificates. It does not yet implement
multi-ingress HA or automatic DNS failover. Keep the Caddy admin API private
and bind it only to loopback or a protected management network.


## Authenticated ingress route API

Configure the local runtime with `configure_ingress(ingress_controller)` before
starting its HTTP server. The authenticated API then supports:

- `POST /v1/ingress/routes` — publish or update a route.
- `GET /v1/ingress/routes?scope=project-a` — list routes for one project.
- `GET /v1/ingress/routes/{scope}/{workload_id}` — inspect one route.
- `DELETE /v1/ingress/routes/{scope}/{workload_id}?expected_version=N` — delete
  using compare-and-swap version protection.

A route request supplies `scope`, `workload_id`, `hostname`,
`target_node_id`, `target_generation`, `upstream_host`, and
`upstream_port`, plus optional TLS and health-path settings. Route responses
never return certificate or private-key filesystem paths. A provider reload
failure during deletion restores the route at a newer version; the route store
does not silently lose a working configuration.
