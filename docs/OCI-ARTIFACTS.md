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
- The local runtime now labels new build images with AEGIS ownership metadata
  and runs a bounded image-tag collector every six hours. It removes only
  `aegis-build:<build-id>` tags older than 30 days, after excluding images
  referenced by desired/actual state or any running or stopped container. It
  never invokes `image prune`, never force-removes images, and removes at most
  20 tags per run. Older unlabelled images are intentionally not collected.
- Disk-capacity reservation for incoming archives and controller-side
  abandoned export cleanup remain open. Rollback and active workload image
  references are protected by durable state plus all-container inspection.

The signed streaming transfer, desired-state gate, disk-capacity preflight,
and reference-aware local image retention are implemented. Production PKI
enrollment and real-cluster rollout validation remain outstanding.


## AEGIS build-image garbage collection

New local builds are labelled `io.aegis.managed=true` and
`io.aegis.build-id=<build-id>`. The local runtime scans only images carrying
that ownership label. An image is eligible only when it has a validated
`aegis-build:<build-id>` tag, is at least 30 days old, is absent from durable
desired and actual workload state, and is not referenced by any container,
including stopped containers. The collector removes tags one at a time without
force and is capped at 20 tags per six-hour cycle. It does not run Docker's
broad `image prune`, does not remove non-AEGIS tags, and does not collect legacy
images that predate the ownership label. If listing or inspecting container
references fails, the collection cycle fails closed.


## Transfer disk-capacity safeguards

Before creating an incoming archive, the node receiver checks free space for
the signed archive size plus a configurable reserve (256 MiB by default). It
tracks concurrent in-process transfer reservations so parallel transfers do
not all spend the same free capacity. During streaming it checks that the
free-space floor remains intact; if the floor is crossed, the transfer aborts
and its partial archive is removed. The check protects the receiver's archive
filesystem; it does not claim to reserve space in a separate OCI daemon data
root or across multiple receiver processes.
