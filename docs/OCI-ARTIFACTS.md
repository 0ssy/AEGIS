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

## Authenticated remote transfer

The remote transport layer adds a signed streaming upload endpoint at
`POST /v1/artifacts` on the remote node's existing mTLS command listener.
The controller client streams the archive without loading it into memory. The
signed metadata binds target node, controller identity, immutable image ID,
archive checksum, byte length, key ID, nonce, message ID, and per-target
sequence. The node validates the controller credential, signature, target,
replay sequence, and configured size limit before importing.

The receiver writes to a private temporary directory, hashes bytes while
streaming, rejects truncated or corrupt bodies, imports through the local OCI
adapter, verifies the imported immutable image ID, and removes the temporary
archive on success or failure. The controller-side gateway only distributes
to registered, trusted, ONLINE nodes.

DeploymentService now exports the built image and requires a matching remote
import receipt before changing desired state or dispatching a workload command.
A failed or unverifiable transfer returns ARTIFACT_DISTRIBUTION_FAILED and
leaves desired state unchanged.

## Remaining distribution work

- Disk-capacity reservation for incoming archives and durable artifact/image
  retention with workload-aware garbage collection. Startup cleanup handles
  stale receiver temporary archives after hard process termination, but does
  not delete imported OCI images or controller-side build/export artifacts.
- Resumable/chunked transfer for very large images and cross-version protocol
  compatibility.
- End-to-end tests with real mTLS certificates and a real OCI daemon, including
  interrupted sockets, node restart during import, disk exhaustion, and provider
  daemon failure.
- Artifact retention, garbage collection, and lifecycle coordination with
  rollbacks and workloads already using an image.

The signed streaming transfer and desired-state gate are implemented, but
production PKI enrollment, real-cluster rollout validation, and artifact
retention policy remain outstanding.
