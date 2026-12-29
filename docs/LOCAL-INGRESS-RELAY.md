# Docker ingress relay

The local and remote Docker runtimes publish workload TCP ports through a small
AEGIS relay container. Workloads remain attached only to their isolated
per-project network. Each relay joins that network and Docker's default bridge,
and exposes only one explicitly configured host binding. Its destination is
fixed to the workload's project-network alias and container port; it does not
accept a destination from clients or act as a general proxy.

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

## Multiple host ports and relay identity

A workload may map more than one host port to the same container port. Each
host binding gets its own relay container. The relay identity hashes the node,
scope, workload ID, generation, host IP, host port, protocol, and container
port, so distinct host bindings cannot collide.

Relays are ensured transactionally for all configured bindings. If a later
binding fails, relays created during that attempt are removed, and pre-existing
relays that were connected or started during the attempt are returned to their
previous state. Rollback failures are reported together with the original error
instead of masking it. Lifecycle cleanup continues to attempt workload removal,
relay cleanup, and volume detachment even when one cleanup operation fails.

## TCP-only validation

The relay supports TCP mappings only. UDP mappings are rejected during workload
validation, before a container is created, started, or restarted. Unsupported
protocols and malformed persisted port metadata also fail closed before side
effects. Other runtime adapters that do not configure an ingress relay keep
their provider-specific port publishing behavior.

## Compatibility and migration

Relays created by the earlier per-container-port naming scheme use the legacy
name `aegis-ingress-<hash(node|scope|workload|generation|container-port)>`.
AEGIS adopts such a relay in place, without recreating or restarting it, only
when all of the following match:

- Ownership labels identify exactly the same node, scope, workload, generation,
  relay component, and container port.
- The container uses the inspected immutable image ID of the managed relay
  image.
- The fixed target host, target container port, and listen port match the
  current workload binding.
- The exact host IP, host port, and protocol binding match the current mapping.

A legacy relay belonging to another workload or scope is never adopted. A
mismatched image or still-ambiguous binding fails closed rather than silently
claiming or deleting another resource. A legacy relay for a different host
binding is left untouched as an older binding and is not counted as the relay
for the new binding.

Existing workload containers created before relay integration keep their old
direct port bindings. To migrate one, publish a new workload generation. If its
existing host port is still held by the old container, stop the old generation
first or choose an unused host port for the new generation. Changing a host
binding in place requires a new workload generation; persisted workload port
metadata is validated before a restart.

## Remote node runtime

`RemoteNodeAgentRuntime` wires a `DockerIngressRelayProvider` into its default
`DockerCLIAdapter` unless a custom `workload_runtime` is injected. The relay
build context defaults to `<repository>/deploy/ingress-relay`. Deployments can
override it with `ingress_relay_context_path`, or inject a
`ingress_relay_provider` implementation. Specifying both context path and
provider, or combining either with a custom `workload_runtime`, is rejected.

If relay image setup or relay creation fails on a remote node, workload start
fails and candidate cleanup runs. The adapter never falls back to direct
`--publish` port binding when a relay provider is configured. A packaged remote
node must provide a readable relay build context or an injected provider.

## Validation

Focused relay, adapter, and remote-runtime regression tests:

```text
python -m unittest tests.test_docker_ingress_relay tests.test_node_agent tests.test_remote_runtime -v
Ran 102 tests in 7.831s
OK
```

Repository-required full test suite:

```text
python -m unittest discover -v
Ran 995 tests in 253.604s
OK (skipped=15)
```

Both commands exited with status 0. The three skipped tests are the opt-in
real-Docker integration tests below. The relay provider tests use a mocked
Docker CLI and do not replace real Docker daemon acceptance coverage.

### Real-Docker integration acceptance

The opt-in integration suite exercises a real local Docker daemon and is skipped
unless `AEGIS_RUN_DOCKER_INTEGRATION=1` is set. Preconditions are a reachable
Docker daemon and locally present `python:3.13-slim` and
`aegis-ingress-relay:1` images; the suite uses `--pull=false` and does not pull
images. It creates uniquely prefixed disposable containers, a network, and a
fixture workload image, then removes exactly those resources and verifies
cleanup.

Verified on Docker client/server `29.6.1` (`linux/amd64`) with local
`python:3.13-slim` (`sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534`)
and `aegis-ingress-relay:1` (`sha256:7d2f3476cf5b818bc0d363a515eb51125e4094fd831379478b3fd7c5df969907`):

```text
$env:AEGIS_RUN_DOCKER_INTEGRATION="1"
python -m unittest tests.test_docker_ingress_relay_integration -v
Ran 3 tests in 39.134s
OK
```

The command exited with status 0. Verified behaviors:

- Two host ports mapped to one workload container port are served through two
  separate relay containers while the workload container has no host port
  bindings and remains attached only to its project network.
- Relay ownership labels, immutable image ID, host bindings, project-network
  attachment, read-only root filesystem, dropped capabilities,
  no-new-privileges, process limit, and CPU/memory limits match expectations.
- Re-ensuring healthy relays is idempotent and does not recreate or restart
  them.
- A legacy-named relay is adopted in place with the same container ID when its
  labels, image ID, command, and binding match, and is removed by scoped stop.
- A UDP mapping is rejected with zero Docker commands issued and no containers
  or network created.

Independent post-test Docker queries found no integration containers, networks,
or `aegis-it-workload:*` fixture images remaining; only pre-existing
`node-local` resources were present.

This is local single-daemon acceptance coverage only. It does not replace the
separate two-node networking, egress, and ingress acceptance checks.
