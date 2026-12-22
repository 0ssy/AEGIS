# AEGIS Workload Resource Contract v1.0

AEGIS workload requests carry an explicit resource_contract_version. The
currently supported version is 1.0. The version is stored with desired
workload state, used when creating the placement reservation, and sent to the
node agent. The node agent rejects unsupported versions before creating a
container. Existing containers without the version label are interpreted as
v1.0 for compatibility.

## Resource fields

| Field | Unit | Placement behavior | OCI runtime enforcement |
|---|---:|---|---|
| cpu_millis | millicores | Reserved as rounded-up CPU cores | Docker --cpus |
| memory_mb | MiB | Reserved against declared node memory and checked against fresh available-memory telemetry | Docker --memory |
| ephemeral_storage_mb | MiB | Reserved against node disk capacity and fresh available-disk telemetry | Docker --storage-opt size=...; container creation fails if the storage driver cannot enforce it |
| runtimes | runtime identifiers | Node must declare the requested runtime | v1.0 deployment currently targets oci |
| volumes | node-local volume references | Volume capacity is reserved by the node-local provider; workload remains node-affine | Provider-resolved bind mounts, generation-fenced single-writer claims |

The contract also carries runtime-specific behavior through the versioned
workload specification: network mode, port mappings, readiness policy,
restart policy, working directory, and persistent-volume mount declarations.
Those fields remain separately validated by the deployment and node-agent
boundaries; a version number does not bypass their allow-lists.

## Example deployment configuration

~~~json
{
  "cpu_millis": 750,
  "memory_mb": 768,
  "ephemeral_storage_mb": 2048,
  "restart_policy": "on-failure",
  "network_mode": "project",
  "volumes": [
    {
      "volume_id": "database",
      "mount_path": "/var/lib/application",
      "read_only": false
    }
  ]
}
~~~

The API currently defaults omitted CPU and memory requests to 1000 millicores
and 512 MiB. Ephemeral storage defaults to zero. Persistent volume capacity is
declared when the volume is provisioned, not inferred from the mount request.

## Enforcement boundaries

- Placement combines declared reservations and fresh host telemetry with
  per-container OCI counters. It rejects a node when any managed container is
  near its memory limit, exceeds the configured CPU-pressure ceiling, or nears
  the runtime PID ceiling; malformed or explicitly unavailable container
  counters fail closed. The current default thresholds are 95% of a container
  memory limit, 200% CPU for an individual container, and 115 PIDs.
- This is a conservative placement safety gate, not a prediction of future
  usage and not dynamic throttling or autoscaling.
- CPU, memory, and ephemeral writable-layer limits are applied by the OCI
  runtime. Unsupported storage-driver quota options fail the create operation
  rather than being silently ignored.
- Persistent volumes are distinct from the container writable layer. Their
  capacity is admission-only unless the node provider has a supported kernel
  quota backend configured. The opt-in XFS backend enforces hard block and
  optional inode-count limits; non-XFS hard quotas remain unsupported.
- A workload with node-local persistent volumes cannot be moved to another
  node without an explicit data transfer/restore operation.
- Version 1.0 supports OCI only. A different runtime must not be selected by
  changing the runtime string alone; it requires a compatible adapter and a
  new contract version with explicit validation and conformance tests.

## Compatibility and versioning

- The control plane and node agent accept only 1.0 today.
- Missing version metadata on pre-existing desired state or containers is
  interpreted as 1.0.
- Unknown versions are rejected before deployment or container creation.
- A future incompatible change must introduce a new version and retain an
  explicit compatibility path for already-running v1.0 workloads.
