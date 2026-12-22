# Ephemeral storage quotas

Status: implemented as an explicit OCI writable-layer quota request with
scheduler reservation and fail-closed runtime enforcement.

## Contract

Deployment configuration accepts `ephemeral_storage_mb` as a non-negative
integer. Zero or omission means no explicit writable-layer quota. A positive
value is reserved against the selected node's declared disk capacity and is
passed to Docker as:

```text
--storage-opt size=<ephemeral_storage_mb>m
```

The quota is checked against the existing container's `HostConfig.StorageOpt`
when a generation is already present. A generation with a different quota is
rejected rather than silently reused.

## Admission

The deterministic scheduler reserves ephemeral disk alongside CPU and memory.
A new placement must satisfy:

- requested disk quota fits the node's declared disk capacity after existing
  reservations;
- the latest host disk sample is fresh;
- available space on Docker's storage filesystem covers the requested quota
  plus the configured 1 GiB safety reserve.

Reservation updates do not double-count their own existing disk reservation.
Releasing a workload releases its disk reservation.

## Enforcement and portability

Docker's storage driver and backing filesystem must support the requested
storage option (for example, overlay2 with project quota support). If Docker
cannot enforce the requested quota, container creation fails. AEGIS does not
silently ignore the request or claim an unenforced quota.

Docker's actual storage filesystem is discovered from the daemon's cached
\`DockerRootDir\`; AEGIS does not assume its state directory shares that mount.
If the Docker storage root cannot be discovered or measured, available disk is
reported as zero and new placements fail closed.

This quota covers the container writable layer. It does not cover persistent
volumes, external bind mounts, or the node's build/artifact cache. Persistent
volumes and their snapshot/backup lifecycle are specified separately in the
storage workstream.

## Validation

Tests cover configuration validation, scheduler disk reservations and release,
live free-space admission, Docker create flags, and rejection of an existing
container generation with a mismatched quota.
