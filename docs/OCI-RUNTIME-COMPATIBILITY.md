# OCI runtime compatibility

## Supported contract

AEGIS currently ships one production adapter: `DockerCLIAdapter`, which
invokes the Docker CLI against a Docker Engine daemon. The adapter implements
the `WorkloadRuntime` lifecycle contract:

- `start(node_id, workload_id, generation, payload)`
- `inspect(node_id, workload_id, generation)`
- `restart(node_id, workload_id, generation)`
- `stop(node_id, workload_id, generation)`

The runtime adapter conformance test exercises create/start, inspect, restart,
and stop through the same adapter surface. The node-agent suite additionally
covers immutable image identity, AEGIS ownership labels, project isolation,
resource limits, volume mounts, readiness healthchecks, and failure handling.
The Docker image-retention adapter tests cover image and container inspection
and safe tag removal.

AEGIS does not currently claim that Podman, containerd, CRI-O, Kubernetes
container runtimes, or arbitrary OCI-compatible CLIs are supported. Their
command syntax, inspect JSON, storage quota behavior, and network semantics
have not been certified by the AEGIS acceptance suite.

## Required Docker Engine behavior

The configured Docker CLI and daemon must support the exact operations used by
the adapter:

- Build: `docker build --network=none --pull=false --iidfile ... --label ...`.
- Image lifecycle: `image inspect`, `image ls --no-trunc --quiet --filter
  label=...`, `image load`, and non-force `image rm`.
- Container lifecycle: `container inspect`, `container ls --all --quiet
  --no-trunc`, `create`, `start`, `restart`, `stop`, and `rm`.
- Container isolation/resource flags: `--pull=never`, `--network=none`,
  `--read-only`, `--cap-drop=ALL`,
  `--security-opt=no-new-privileges:true`, `--pids-limit`, `--cpus`,
  `--memory`, and optional `--storage-opt size=...`.
- Inspect fields: immutable `Id`/`Image`, `Config.Image`,
  `Config.Labels`, `Config.Healthcheck`, `State.Running`,
  `State.Status`, `State.Health`, `HostConfig.NetworkMode`,
  `HostConfig.StorageOpt`, and bind `Mounts`.
- Networking: bridge `network create/inspect`; Swarm overlay features require
  an initialized Docker Swarm and the configured overlay provider.

AEGIS intentionally does not publish a minimum Docker Engine version until
the full matrix is tested against actual daemon releases. A passing mocked CLI
test proves command construction and response handling, not compatibility with
a specific host's daemon or storage driver.

## Host preflight and acceptance

Run these commands on each participating Linux node before joining it to an
AEGIS production fleet:

```sh
docker version
docker info
docker info --format '{{.Driver}} {{.DockerRootDir}}'
docker image ls --no-trunc
docker container ls --all --no-trunc
```

Then run the node-specific AEGIS acceptance suite against that daemon. Verify
that requested CPU/memory/PID limits appear in container inspect output, the
read-only root and capability restrictions are applied, network isolation is
effective, the selected storage driver enforces the requested writable-layer
quota, health status is reported, and stopped containers remain visible to the
image-retention reference scan.

If any required operation or inspect field is unsupported, AEGIS must fail
closed for that feature. Do not silently fall back to a mutable image tag,
unbounded writable layer, weaker isolation, or unverified storage quota.

## Optional host capabilities

- Docker Swarm overlay networking is an optional multi-node network capability;
  it is not implied by a standalone Docker daemon.
- Ephemeral writable-layer quota enforcement depends on the Docker storage
  driver. Unsupported enforcement causes container creation to fail.
- Persistent-volume hard block and inode quotas are enforced by the separate
  Linux XFS project-quota backend; this is not an OCI engine feature.
- VM/hypervisor execution, GPU/NUMA scheduling, and live migration are not
  current AEGIS runtime capabilities.
