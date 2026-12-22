# Node resource telemetry and admission control

Status: implemented host-level observations and conservative placement admission.
This is not yet per-container accounting or a storage-quota system.

## Collection

`HostResourceMonitor` runs inside both the local and remote node-agent
heartbeat paths. It reports:

- `cpu_count`: host logical CPU count.
- `cpu_load_1m`: one-minute host load average when the platform exposes it.
- `memory_total_mb` and `memory_available_mb`: Linux `/proc/meminfo`
  values when available.
- `disk_total_gb` and `disk_available_gb`: filesystem capacity for the
  configured node data path.
- `observed_at`: timezone-aware UTC timestamp.

Unsupported measurements are `null`, never fabricated as zero. The heartbeat
health object is covered by the existing HMAC signature and is persisted by
the control plane. The fleet stores the latest accepted sample in the node
record metadata under `resource_usage`.

## Placement policy

The deterministic scheduler continues to enforce declared node CPU/memory
capacity and serialized workload reservations. For a new placement, when a
resource sample is present, it additionally requires:

- sample age no greater than 60 seconds;
- one-minute load per logical CPU below 2.0;
- available memory at least the requested workload memory plus a 256 MiB
  safety reserve;
- at least 1 GiB available on the node data filesystem.

A stale sample rejects new placement rather than being interpreted as free
capacity. Existing workload reservation updates do not re-count their own
observed resource use. Missing telemetry preserves compatibility with nodes
that have not yet upgraded, while declared-capacity reservations still apply.

These are conservative admission thresholds, not resource guarantees. CPU
load average is not a precise CPU utilization percentage. Memory availability
is host-level and may include cache reclaimability. Disk availability is
filesystem-wide and is not a per-workload quota.

## Current limitations

- Per-container CPU, memory, block I/O, and process metrics are not yet
  collected or attributed to individual workloads.
- Disk capacity is observed but not reserved per workload.
- Ephemeral storage quotas and bounded artifact/build cache eviction remain
  outstanding.
- Scheduler decisions do not yet forecast future demand or migrate workloads.
- The monitor does not require psutil, a paid agent, or a cloud telemetry API.

## Validation

- Unit tests cover Linux memory parsing, unsupported metric fallbacks, and
  timezone validation.
- Heartbeat tests verify signed resource telemetry validation and persistence.
- Fleet tests verify resource metadata survives registry persistence.
- Scheduler tests verify CPU pressure, low memory, low disk, stale samples,
  and reservation updates.
