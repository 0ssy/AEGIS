# OCI Artifact Archive Handling

## Status

The local builder and node runtime now expose bounded archive export/import
primitives for immutable OCI image IDs. These primitives are a prerequisite
for remote artifact distribution; they do not yet implement the authenticated
network transfer or deployment integration.

## Export

LocalOCIBuilder.export_artifact accepts only a sha256 image ID and writes a
Docker image archive to a caller-selected destination that must not already
exist. It uses the configured Docker-compatible executable without a shell,
enforces the builder timeout, requires a non-empty regular output file, and
returns the image ID, archive path, byte size, and SHA-256 checksum of the
archive bytes.

The image ID and archive checksum are distinct values: the former identifies
the immutable OCI image, while the latter detects corruption of the serialized
archive during transfer.

## Import

DockerCLIAdapter.load_artifact accepts a regular archive file, enforces a
caller-configurable maximum archive size, invokes the OCI CLI without a shell,
and then inspects the imported image by immutable ID. It succeeds only when
the resulting image ID exactly matches the expected digest. It never pulls an
image from a registry or accepts mutable tags as the expected identity.

## Remaining distribution work

- Authenticated, mutually authenticated TLS upload endpoint on each remote node.
- HMAC-signed artifact metadata, replay protection, transfer sequence, and
  bounded streaming body handling.
- Controller-side per-node artifact client and retry semantics.
- Temporary-file lifecycle, interrupted-transfer cleanup, disk-space checks,
  and import failure recovery.
- Integration into DeploymentService so remote desired state is not committed
  until the target node confirms the artifact is present and verified.
- End-to-end tests for corrupt, truncated, oversized, replayed, unauthorized,
  and interrupted transfers.

Until these are implemented, remote deployment remains disabled. The archive
primitives alone are not evidence of remote artifact distribution.
