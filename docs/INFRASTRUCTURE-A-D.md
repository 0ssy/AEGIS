# AEGIS Infrastructure Integration: A–D

This document tracks the infrastructure workstreams that must be complete
before the developer-platform milestone begins. It is intentionally an
implementation record, not a product-completion claim. Update it whenever a
capability is added, its acceptance evidence changes, or a limitation is
removed.

## Current position

AEGIS has a runnable local control-plane composition and integrated remote
node execution foundations. The platform can communicate with trusted remote
nodes, transfer immutable OCI artifacts, and place new workloads using
declared CPU and memory capacity. It is not yet a complete multi-node
infrastructure environment.

The workstreams are:

- **A — Distributed infrastructure and orchestration**
- **B — Compute and workload runtime**
- **C — Networking**
- **D — Persistent storage and data recovery**

Developer projects, source integration, dashboards, SDKs, and general-purpose
developer workflows are deliberately outside this effort.

## A — Distributed infrastructure and orchestration

### Implemented foundations

- Operator-controlled one-time bootstrap-token issuance through
  `python -m control_plane.pki_cli issue-token`. The CLI prompts for the CA
  passphrase, requires an existing CA key/certificate pair, issues only for
  registered non-revoked nodes, emits the token once for out-of-band delivery,
  and does not approve node trust.
- Persistent node-fleet registry with explicit PENDING, TRUSTED, and REVOKED
  trust states.
- Capability declarations, credential-fingerprint binding, authenticated
  heartbeats, stale-node monitoring, and trust-gated acknowledgements.
- Remote node-agent runtime with durable command inbox, controller fencing,
  replay protection, execution-time generation checks, heartbeat and
  acknowledgement delivery.
- Controller-side mTLS gateway integrated with local runtime lifecycle.
- Signed streaming OCI artifact transfer. The controller verifies the
  remote import receipt before committing desired state or dispatching work.
- Deterministic multi-node placement for new deployments using trusted,
  ONLINE nodes, declared OCI capability, CPU/memory capacity, and serialized
  reservations.
- Project-scoped workload identity and generation fencing.
- Self-hosted ECDSA CA, identity-bound node/controller certificates, hashed
  one-time bootstrap tokens, certificate issuance, revocation records, signed
  CRLs, bootstrap-token certificate rotation, and optional mTLS peer
  identity/CRL enforcement.
- Authenticated node certificate renewal over a dedicated mTLS HTTP
  transport (PR #77). The server derives node identity from the TLS handshake,
  validates the current certificate and live revocation state, validates the
  replacement CSR, issues the new certificate, and then revokes the prior
  serial. The client verifies the returned CA pin, certificate signature,
  identity, validity, and CSR public key. The real local mTLS integration test
  covers successful renewal and rejection of old-certificate replay. See
  [PKI certificate renewal](PKI-CERTIFICATE-RENEWAL.md). Exact-head CI passed
  all 633 tests.
- The controller gateway can reload the node CA and CRL on its
  acknowledgement, heartbeat, and renewal listeners without rebinding ports.
  The gateway registers with the CA and reloads all three listeners after
  every CRL publication, including out-of-band revocation. A live peer
  verifier rejects revoked serials even if a TLS context reload fails.
- Encrypted CA-only backup format v1 and full controller security-state
  backup format v2, including the CA key/certificate/CRL/revocations and the
  separate NodeEnrollmentService bootstrap-token database (PR #95). Version 2
  takes coordinated enrollment-then-CA locks, uses SQLite online snapshots,
  verifies both restored databases before publishing, and preserves token
  consumption/replay state across recovery. The CLI explicitly reports whether
  enrollment state was included; systemd and Windows scheduling can include the
  active enrollment database. Exact-head CI passed 673 tests. See
  [PKI backup and recovery](PKI-BACKUP-RECOVERY.md).
- Encrypted controller-state backup v1 (PR #101) captures the persistent
  fleet registry, desired/actual state and durable command outbox/acknowledgements,
  plus the scheduler's controller epoch/lease, workload leases, and dispatch
  records. It uses a fixed cross-store lock order, SQLite online snapshots,
  non-destructive restore, and pre-publication schema/integrity validation.
  Operators must pause deployments, reconciliation, and fleet mutations while
  creating a globally aligned snapshot because the stores do not share a
  cross-database transaction. Exact-head CI passed 684 tests.
  See [controller state backup](CONTROLLER-STATE-BACKUP.md).
- Scheduled local backup automation (systemd timer and Windows Scheduled Task),
  process-safe overlap prevention, restore-before-publish verification, local
  retention, and optional OpenSSH SFTP replication with strict host-key
  checking and remote SHA-256 verification (PR #91). Failed remote replication
  preserves the verified local backup and does not prune previous history.
  Exact-head CI passed 665 tests.
- Node PKI lifecycle acceptance is now covered end to end. PR #86 verifies
  two-node renewal, durable revocation, CA/enrollment database recovery, and
  controller renewal-listener restart. PR #88 exercises the real supervised
  `RemoteNodeAgentRuntime`: automatic encrypted identity rotation with SAN
  preservation, post-rotation heartbeat and command acknowledgement, then a
  controller gateway restart followed by heartbeat reconnection and another
  successful command/acknowledgement cycle. The exact-head suite passed 650
  tests. Node-side scheduling, atomic key/certificate installation, runtime
  TLS reload, CA-wide CRL listener reload, and live peer verification are
  implemented. See [node PKI enrollment](NODE-PKI-ENROLLMENT.md).

- End-to-end test coverage for matching, mismatched, and revoked controller
  certificate identities over an actual local HTTPS command transport.
- Two-node integration coverage with separate HTTPS command/artifact servers:
  signed commands route only to their target node, signed OCI archives import
  on both nodes, and each accepted command executes through that node's
  NodeAgent with controller-fence and scoped desired-generation checks.
- Full single-node RemoteNodeAgentRuntime lifecycle integration over real
  mTLS: authenticated heartbeat renews and persists the controller lease,
  signed OCI artifact transfer imports the image, NodeAgentService executes a
  scoped command, and the terminal acknowledgement is persisted by the
  control-plane SQLite repository.
- Durable reconciliation and placement recovery are covered across controller
  restarts. `LocalControlPlaneRuntime` starts remote listeners before its first
  reconciliation, acquires a persisted controller lease, and runs the fenced
  reconciliation service in its managed lifecycle. Deployment reconstructs
  placement reservations from persisted desired-state resources before making
  new placement decisions. Tests now close and reopen the SQLite stores to
  verify controller epoch advancement after lease expiry and reconstruct a
  node's CPU/memory reservation after a controller restart; the placement
  suite also verifies concurrent reservations cannot overcommit a node.
- Separate-process remote node lifecycle coverage verifies command
  execution and durable acknowledgement, clean process shutdown, node-offline
  detection, restart from the same data directory, persistence of the last
  accepted controller identity/epoch, and authenticated heartbeat recovery.
  An expired persisted lease is inspectable for recovery diagnostics but never
  authorizes command execution; a fresh authenticated heartbeat must renew it.
- Two-node separate-process integration runs two independent remote node
  processes concurrently. Each imports the signed artifact, executes only its
  addressed scoped workload, and reports a durable acknowledgement. When one
  process stops, the peer remains online and continues executing. The stopped
  node restarts with its durable inbox/fence state, rejects a replay without a
  second execution, renews to a higher controller epoch, and rejects an old
  controller-epoch command.
- A live-node heartbeat partition test uses a transparent TCP fault proxy while
  leaving the isolated node process and command endpoint alive. It verifies
  offline detection, peer continuity, heartbeat recovery, higher-epoch renewal,
  stale-epoch rejection at the node receiver, and successful new-epoch work.
  The exact-head run for commit `b5ffed2` passed all 549 tests. PR #67 adds encrypted, authenticated offline CA backup and staged non-destructive restore, with seven focused recovery tests; exact-head commit `9c77ebc` passed all 556 repository tests. PR #68 adds the operator token-issuance CLI; its exact-head code/test commit `1e81845` passed all 560 repository tests.

### Still required

- Paired recovery-set packaging, staged atomic restore, local retention, and
  strict-host-key SFTP replication are implemented. The scheduled paired
  runner stops the controller service when it is active, waits for the durable
  controller lease to expire, creates and restore-verifies the recovery set,
  replicates it, and restores the service to its prior running state. Linux
  systemd and Windows Scheduled Task configurations are documented. Node-local
  command inboxes, runtime state, OCI images, and volume data remain outside
  this recovery set and need separate node/storage recovery procedures. The
  isolated restore-drill command (`python -m scripts.verify_recovery_set`)
  restores a recovery set into a private temporary directory, reopens the CA,
  validates the node registry, and checks both SQLite stores without touching
  active data. The monthly off-host drill now has a systemd oneshot service
  and persistent timer: it discovers the newest paired recovery set on the
  SFTP destination, verifies the remote digest, downloads through strict-host-key
  SFTP, verifies the local digest before atomic publication, runs the isolated
  restore drill, and writes a secret-free, mode-0600 JSON report. The new
  `python -m scripts.verify_offhost_recovery_set` runner is covered by tests for
  empty remote stores, unsafe names, and transfer tampering. Installation and
  operations are documented in
  [automated off-host recovery drills](AUTOMATED-OFFHOST-RECOVERY-DRILLS.md).
  The actual monthly exercise still requires the operator's real SFTP host,
  credentials, and installed systemd environment; CI can verify the protocol
  and restore mechanics but cannot prove access to that host. CA key rotation
  and multi-CA migration remain separate release gates. See [recovery drills](RECOVERY-DRILLS.md),
  [paired recovery sets](PAIRED-RECOVERY-SETS.md),
  [PKI backup and recovery](PKI-BACKUP-RECOVERY.md), and
  [controller state backup](CONTROLLER-STATE-BACKUP.md).
- A documented active-controller failure model and stronger multi-host
  coordination if multiple control-plane replicas are supported. Lease expiry
  intentionally blocks new commands but does not stop healthy running workloads.
- Safe node-loss recovery. Automatic migration remains disabled until storage
  ownership, fencing, and recovery semantics make duplicate stateful execution
  impossible.

### Acceptance gate

A clean test environment must enroll at least two nodes, approve trust
separately from enrollment, place workloads on eligible nodes, transfer and
verify immutable artifacts, execute commands remotely, ingest authenticated
heartbeats and acknowledgements, reject revoked/mismatched identities, and
recover safely after a node disconnect/reconnect. Capacity reservations must
not overcommit nodes under concurrent deployment requests. Paired recovery
acceptance must additionally restore a copy fetched from the off-host
destination in an isolated environment and retain the drill report and digest.

## B — Compute and workload runtime

### Implemented foundations

- Bounded local OCI image builds with allowed build roots, no-pull/network-
  disabled build behavior, immutable image-ID verification, durable build
  records, worker leases, bounded retries, and stale-worker fencing.
- Digest-pinned OCI execution; the runtime does not pull mutable image tags.
- Conservative container defaults: read-only root filesystem, all Linux
  capabilities dropped, no-new-privileges, bounded PIDs, and network isolation
  by default.
- Explicit CPU and memory limits on created containers.
- Versioned workload resource contract v1.0 is carried from deployment
  requests into desired state, placement reservations, and the node agent (PR
  #97). It covers CPU, memory, ephemeral storage, OCI runtime requirements, and
  node-local volume declarations. Unknown versions are rejected; legacy
  unlabelled containers are treated as v1.0. Exact-head CI passed 676 tests.
- Ephemeral writable-layer storage limits are applied through the OCI engine's
  storage quota option. Unsupported storage-driver enforcement fails container
  creation instead of silently dropping the requested limit.
- Fresh per-container CPU, memory, and PID counters now participate in
  placement admission (PR #99). Placement rejects nodes with containers at
  configured pressure thresholds, accounts for aggregate observed container
  CPU/memory alongside declared reservations, and fails closed on malformed
  workload-counter telemetry. Reconciliation propagates the resource-contract
  version through the durable node command boundary. Exact-head CI passed 680
  tests.
- Allow-listed restart policies and immutable generation-aware container
  identities.
- OCI healthcheck readiness gates with READY, NOT_READY, and UNHEALTHY
  outcomes; unhealthy restart requires explicit policy.
- Same-node generation promotion waits for the candidate's OCI healthcheck to
  report healthy before retiring older AEGIS-owned generations. Failed,
  unhealthy, exited, or timed-out candidates are removed while the previous
  generation remains running.
- PR #105 adds a durable rollout state machine with readiness-gated promotion,
  a stabilization window, reversible traffic switching, post-promotion health
  rollback, and deferred previous-generation cleanup. Stateful rollouts fail
  closed until volume handoff and single-writer fencing are implemented.
- PR #107 persists rollout history in the local runtime and exposes
  authenticated list/detail endpoints with append-only transition events.
- PR #110 allows the node agent to stop any exact non-current generation while
  still rejecting attempts to stop the currently desired generation. This is
  required to clean up a failed future candidate after desired-state rollback.
- Managed cross-node blue/green rollouts are wired through
  `LocalControlPlaneRuntime.configure_managed_rollouts()` and authenticated
  `POST /v1/rollouts`. The deployment service gives each generation a unique
  instance identity while preserving its logical workload ID. Candidate
  dispatch, trusted/ONLINE target admission, actual-state OCI health checks,
  ingress switching, readiness timeout, stabilization, automatic rollback,
  and generation-specific stop dispatch are connected to durable state.
- PR #106 adds a Caddy ingress adapter with health-aware upstream routing,
  automatic or provided TLS, and rollback-safe route reloads. Its
  `switch_rollout_target` method supplies the traffic-switch callback for the
  rollout coordinator.
- Remote OCI artifact distribution and remote execution on trusted nodes.

### Still required

- Per-container pressure-aware placement is implemented as a conservative
  admission gate, not dynamic throttling or autoscaling. The local runtime
  supervises expired build-lease recovery without racing synchronous queued
  builds, node artifact receivers remove only stale AEGIS-owned transfer
  archives on startup, and a reference-aware image collector removes only
  30-day-old AEGIS build tags absent from durable state and all containers.
  Incoming archive transfers now preflight disk capacity, account for
  in-process reservations, and maintain a configurable free-space floor;
  controller exports use a private workspace with startup cleanup for stale
  abandoned directories. Storage-provider failover remains open. Persistent-volume hard block and inode quotas are
  available through the opt-in XFS project-quota backend (PR #93); non-XFS
  enforcement and live host acceptance remain D release gates.
- Managed stateless blue/green deployment and rollback are implemented,
  but two-node live acceptance remains required: verify artifact transfer,
  readiness heartbeat authenticity, route switching, rollback during node
  partition, and deferred cleanup after a disconnected node returns. Stateful
  rollouts remain fail-closed until volume handoff and single-writer fencing
  are implemented.
- Docker Engine is the only certified OCI runtime adapter. The lifecycle
  conformance test and compatibility matrix are documented in
  [OCI runtime compatibility](OCI-RUNTIME-COMPATIBILITY.md). Podman,
  containerd, and CRI-O are not certified. VM/hypervisor execution, GPU/NUMA
  scheduling, and live migration are not current capabilities and must not be
  implied.

### Acceptance gate

On two real trusted nodes, prove digest verification, resource limits,
isolation defaults, generation-specific desired/actual state, authenticated
health reporting, route switching, readiness timeout, rollback during node
partition, and deferred cleanup after reconnection. A failed or unhealthy
replacement must not silently destroy the last known-good workload; the old
generation may be retired only after the new candidate remains healthy for the
full stabilization window.

## C — Networking

### Implemented foundations

- Workloads default to isolated networking.
- An opt-in per-project internal OCI bridge network is created on each node.
- A provider-neutral overlay contract and Docker Swarm adapter create stable,
  encrypted, internal, attachable project overlays shared across nodes.
- Workloads receive project-local network aliases; Docker overlay DNS provides
  same-project workload discovery on the shared network.
- The control plane provisions an overlay before deployment dispatch; node
  agents inspect and attach to the same project network.
- Explicit host-port mappings are allow-listed and bind to loopback by default.
  Binding to `0.0.0.0` requires an explicit configuration value.
- A repeatable two-node Docker Swarm smoke test verifies overlay ownership,
  cross-node alias/HTTP connectivity in both directions, and cross-project
  alias isolation using two distinct Docker contexts (`scripts/verify_overlay_network.sh`).
- Network names and labels are derived from project scope; adapters reject
  pre-existing networks that do not match AEGIS ownership and isolation policy.
- PR #106 adds durable managed ingress routes and a Caddy provider with
  automatic HTTPS, operator-provided certificates, upstream health checks,
  atomic config reloads, and route rollback on provider failure. The
  authenticated local API supports route publish/list/inspect and
  compare-and-swap deletion; certificate and private-key paths are redacted
  from route responses, and failed deletion reloads restore the route at a
  newer version.
- PR #108 adds project-scoped default-deny egress policies. Workloads remain on
  internal overlays; a pinned, hardened proxy container is attached to the
  project overlay and outbound bridge. Deployment admission injects managed
  HTTP(S) proxy variables, and the proxy enforces DNS host/port allowlists,
  public-address-only resolution, and overlay-client CIDRs.
- Project proxy and overlay cleanup now require explicit workload-drain
  confirmation, verify AEGIS ownership labels, and preserve Docker's refusal
  when live endpoints remain attached. The new
  `scripts/verify_networking_acceptance.sh` combines overlay isolation,
  two-node allow/deny egress, proxy-bypass rejection, optional private-DNS
  rejection, and certificate-verified public ingress checks.

### Release acceptance still required

- Execute and record `scripts/verify_networking_acceptance.sh` against two
  participating Swarm nodes with real project workloads, egress proxies, and
  a public HTTPS route. CI cannot provision or certify the user's live cluster.
  This is the remaining release gate for the implemented C baseline.

### Future networking capabilities (not blockers for the current baseline)

- Automated Swarm cluster initialization, join-token rotation, manager quorum
  recovery, and node membership repair.
- An alternative WireGuard overlay provider and provider conformance tests.
- Multi-ingress high availability, automatic DNS record lifecycle/failover,
  and network partition recovery. The current Caddy adapter is a single
  configured ingress endpoint.
- UDP/raw-socket egress policies, transparent proxy support, and host-level
  network telemetry/partition handling remain unsupported.

### Acceptance gate

Run `scripts/verify_networking_acceptance.sh` with two distinct Docker
contexts and project-specific allow/deny destinations. It must prove stable
same-project cross-node connectivity, cross-project isolation, default-deny
egress on both nodes, no direct-egress bypass, and public managed ingress over
certificate-verified HTTPS. Capture the full output and node/overlay evidence
as release artifacts. Node loss and reconnect must not leave stale or
conflicting routes; live cluster acceptance remains an operator gate.

## D — Persistent storage and data recovery

### Current status

**Implemented foundation — PR #61 merged to main (commit `35cf5a9`; 544 CI tests passed).**

The node-local persistent-storage foundation is now part of `main`:

- Versioned project-scoped volume and mount contracts with explicit node
  affinity, single-writer access, and generation-fenced attachment claims.
- A private local-filesystem provider with durable SQLite metadata, capacity
  admission reservations, safe path handling, and deletion protection.
- An optional XFS project-quota backend applies and verifies kernel-enforced
  hard block and inode-count limits per volume (PR #93). It requires an XFS
  mount with prjquota/pquota and fails closed on unsupported filesystems or
  missing mount options. Optional `inode_limit` is persisted and exposed as
  `inode_quota_enforced`; the local volume API and remote node command carry
  the requested inode quota. Admission-only providers reject inode-limit
  requests instead of pretending to enforce them.
- Docker bind-mount integration through provider-resolved paths only; workload
  requests cannot supply host paths.
- Authenticated loopback API for volume create/list/inspect/delete, snapshots,
  backups, backup import, and restore.
- Detached-volume snapshots with versioned manifests, SHA-256 integrity,
  retention, traversal/symlink/special-file rejection, staged extraction, and
  atomic restore into a new volume.
- Portable backup import and restore onto a second provider with a different
  node identity.
- Remote node runtime composition includes its own node-local volume provider.
- Optional fail-closed live-volume encryption enforcement (PR #75) verifies
  both the storage root and its dedicated `volumes` directory against an
  active LUKS1/LUKS2 mapper. Local and remote runtime constructors can require
  this check; encrypted-volume metadata is persisted and the provider refuses
  to reopen such a database without a successful verifier. The operator
  retains responsibility for device setup, unlock, recovery keys, and
  boot-time availability. Exact-head CI passed all 627 tests.
- Signed, replay-protected mTLS streaming exports node-local backup archives to
  the controller. The controller verifies the node-signed metadata, scope,
  credential identity, byte count, and SHA-256 before importing the archive;
  encrypted backups retain their key ID and require the matching receiving
  keyring for restore. Controller-mediated replication now copies encrypted,
  signed backups between two trusted online nodes. Repeated imports with
  identical content are idempotent, while conflicting content under the same
  backup ID is rejected.
- An optional encrypted incremental ZFS provider now creates raw
  `zfs send -w` full/incremental streams, transfers them over strict-host-key
  SSH, verifies destination snapshot GUIDs, receives replicas read-only and
  unmounted, and retains a bounded snapshot window while preserving the latest
  common base. It can be wrapped by the application-quiescence adapter and is
  wired through the local runtime's native replication-provider contract. See
  [ZFS block replication](ZFS-BLOCK-REPLICATION.md). This is periodic
  asynchronous block-level replication, not synchronous mirroring.
- An optional IPMI STONITH provider now powers off the source through its
  out-of-band BMC, confirms chassis power-off, and issues short-lived HMAC
  fencing proofs that are revalidated against BMC state. The default runtime
  does not configure it. See [IPMI STONITH fencing](IPMI-STONITH-FENCING.md).
- PR #111 adds a durable volume-checkpoint replication coordinator, a
  `RemoteGatewayBackupReplicator` adapter for the existing signed mTLS archive
  transfer, recovery-point age checks, offline grace tracking, and
  fencing-proof-gated destination promotion. Policy/checkpoint history is
  persisted in the local runtime and exposed through authenticated read-only
  API endpoints.
- Tests cover persistence across provider restart and detach/reattach,
  generation-fenced attach and detach, container mount arguments, deployment
  node affinity, authenticated API and node-local CLI workflows, interrupted
  writes, corruption/path traversal, retention, concurrent attach/delete, and
  cross-node restore.

### Still required

- Hard quotas on non-XFS filesystems and live acceptance on a participating
  XFS host. CI exercises quota command contracts and provider rollback, but
  the live script `scripts/verify_xfs_project_quotas.sh` must still be run as
  root on an actual XFS/prjquota host to prove both block and inode writes fail
  with EDQUOT. The default provider remains admission-only unless explicitly
  configured with the XFS backend.
- Live acceptance of the host-encryption gate on a participating LUKS host,
  including boot-time unlock, reboot recovery, and workload I/O while the
  encrypted mapper is mounted. PR #75 adds fail-closed
  `require_encrypted_storage` enforcement with the built-in direct-LUKS
  verifier or an operator-supplied verifier. Snapshot archives and portable
  backups separately support optional AES-256-GCM encryption with durable
  rotation journals and runtime keyring injection (PR #74).
- Synchronous block mirroring and zero-RPO replication are not implemented.
  The optional ZFS provider performs periodic asynchronous raw incremental
  block streams; its RPO is bounded by configured interval plus send/receive
  time and failures. The built-in local filesystem provider still snapshots
  detached volumes only. Production use of the ZFS provider requires real
  encrypted-dataset, key-unlock, application-quiesce, and interrupted-stream
  acceptance on both participating hosts.
- Optional IPMI STONITH, HMAC proof verification, and ZFS destination
  promotion adapters now exist and can be wired into the coordinator. They are
  not configured by default. Production automatic failover remains disabled
  until the operator validates out-of-band BMC power control, source boot-time
  fencing/rejoin, destination key unlock, mount promotion, and split-brain and
  network-partition scenarios on the actual hardware. The coordinator fails
  closed unless all three adapters are configured and the proof is valid.
- Live Docker-daemon replacement and mount-recovery smoke tests on an operator
  node; CI uses a deterministic fake Docker runner.
- Further fault injection for interrupted archive writes and concurrent
  attach/delete races. Snapshot and backup rotation recover interrupted
  per-file replacements; host-level LUKS device provisioning and key recovery
  remain operator responsibilities.

### Acceptance gate

Provider-level tests must prove data survives provider restart and detach/reattach
under a new workload generation. A snapshot must be restorable into a new volume
and pass integrity verification. A failed restore must leave the source snapshot
and existing volume untouched. Scheduling must never move a workload away from
node-local data without an explicit supported data-movement operation. Live
Docker-daemon acceptance remains a separate operator validation.

## Integration rules

- Every feature needs contracts, tests, operational documentation, and
  explicitly stated limitations before it is described as implemented.
- No automatic node-loss migration for stateful workloads before storage
  replication or verified transfer is available.
- AI/intelligence output may inform scheduling or remediation but cannot grant
  execution authority.
- Preserve local-first operation and do not introduce a mandatory paid cloud,
  registry, networking service, or AI API.
- Keep the current modular control plane; introduce independent services only
  when isolation or scaling evidence requires them.

## Change log\n- 2026-12-22: Merged PR #112 (isolated paired-recovery restore drill; 728 tests) and PR #113 (scheduled paired recovery with controller stop/lease wait/restart and optional off-host SFTP; 735 tests). PR #111 adds durable volume checkpoint replication and fencing-proof-gated failover orchestration; continuous block replication and production fencing remain host/provider acceptance gates.\n

- 2026-12-22: Added PR #111 volume checkpoint replication orchestration, signed mTLS backup transfer adapter, fencing-proof-gated promotion, persistent checkpoint history, and read-only replication status API. Continuous block replication and production fencing remain explicitly gated.
- 2026-12-22: Merged PR #108 (default-deny project egress proxy and deployment-time policy injection; 724 tests), PR #107 (authenticated rollout history API; 712 tests), PR #106 (managed Caddy ingress and rollback-safe route switching; 710 tests), and PR #105 (durable readiness-gated rollout coordinator; 702 tests). PR #104 wires paired controller recovery into the offline operator CLI (694 tests), PR #103 adds controller restart/fencing acceptance (691 tests), and PR #102 adds paired recovery-set packaging and atomic restore (690 tests).
- 2026-12-22: Merged PR #102 (paired PKI/controller recovery-set packaging and atomic restore; 690 tests), PR #101 (encrypted fleet, desired-state, and scheduler backup v1; 684 tests), PR #99 (per-container pressure-aware placement and command-contract propagation; 680 tests), PR #97 (versioned workload resource contract v1.0; 676 tests), PR #95 (encrypted controller backup v2 with enrollment-token replay-state recovery; 673 tests), PR #93 (verified XFS hard inode-count quotas through provider, local API, and remote node command; 670 tests), PR #60 (encrypted project overlay foundation), PR #61
  (persistent storage foundation), PR #63 (separate-process remote node
  restart and durable lease recovery), PR #64 (last-known-good workload
  generation protection), PR #70 (XFS hard project quotas), and PR #71
  (encrypted portable backups and journaled key rotation). Exact-head CI passed
  499, 544, 546, 549, 575, and 587 tests respectively; PR #72 adds durable
  outbox-dispatched remote volume/snapshot/backup management over signed mTLS
  with node acknowledgements and status polling; PR #73 adds signed streaming
  remote backup export/import with integrity verification and a lazy gateway
  client. Exact-head PR #73 CI passed all 608 tests. PR #66 adds two independent node processes and live heartbeat
  partition/recovery coverage. Exact-head commit `b5ffed2` passed all 549
  tests. PR #67 adds encrypted offline CA backup and staged non-destructive
  recovery; its exact-head commit `9c77ebc` passed all 556 tests, including
  seven focused backup/recovery tests. Remaining A–D release gates are tracked
  above: automated PKI renewal/reload and controller recovery, complete
  readiness-gated rollout coordination, live two-node Swarm validation and
  managed ingress/policy, non-XFS quotas and live XFS inode acceptance, actual LUKS host boot/unlock/
  recovery acceptance, continuous live-volume replication and automatic
  failover, application-consistent online snapshots, remote mTLS volume
  management, and live Docker storage validation. PR #71 adds optional
  AES-256-GCM encryption for portable backups and journaled backup-key
  rotation; PR #74 extends archive encryption to snapshots. PR #70 adds an optional XFS
  project-quota backend and a live kernel enforcement script; CI validates the
  provider/backend contracts, while a real XFS host is still required for the
  kernel acceptance gate.
  PR #69 adds node-side readiness-gated generation promotion; exact-head commit
  `35212c6` passed all 566 tests, including failure-injection coverage for
  unhealthy, timed-out, and missing-healthcheck candidates. PR #74 adds
  AES-256-GCM snapshot archive encryption and journaled snapshot-key rotation
  (616 tests). PR #75 adds fail-closed LUKS live-volume encryption verification
  and enforcement (627 tests). PR #76 adds authenticated certificate renewal
  without a second bootstrap token (632 tests). PR #77 adds the mTLS renewal
  HTTP transport and real client/server integration coverage (633 tests).
  PR #80 adds authenticated encrypted backup replication between trusted
  online nodes; exact-head CI passed 637 tests after incorporating the
  certificate-renewal work merged on main.


- 2026-12-22: Added automated monthly off-host paired-recovery restore drills. The runner discovers the newest remote recovery set, verifies remote and downloaded SHA-256 digests over strict-host-key SSH/SFTP, runs isolated restore checks, and atomically records a secret-free report. Real destination connectivity remains an operator acceptance check.


- 2026-12-22: Added restart acceptance for durable controller fencing and desired-state-backed placement reservation recovery. The tests reopen SQLite state as a new process would and verify expired controller leases advance the fencing epoch while persisted workload placement continues to reserve node capacity.


- 2026-12-22: Added supervised recovery for expired RUNNING build leases and safe startup cleanup of stale node artifact-transfer archives. Recovery never claims QUEUED builds, avoiding a race with synchronous deployment requests; cleanup ignores symlinks, fresh transfers, and unrelated files.


- 2026-12-22: Added D's reusable application-quiescence checkpoint wrapper. It resumes applications after snapshot errors and refuses to publish a checkpoint if resume fails; storage-native online snapshot support and continuous block replication remain provider/host acceptance gates.


- 2026-12-22: Added reference-aware OCI image retention. New builds carry explicit AEGIS ownership labels; the local runtime removes at most 20 old build tags per six-hour cycle only after checking durable desired/actual state and every container, including stopped containers. No force removal or broad image-prune command is used.


- 2026-12-22: Added incoming-artifact disk-space reservation and free-space-floor checks, plus private controller export workspaces with bounded stale-directory cleanup on restart. Transfer and export workspaces are removed on normal completion; stale AEGIS-owned temporary data is removed after the configured age.


- 2026-12-22: Added a formal Docker Engine runtime lifecycle conformance test and documented the supported engine contract, required inspect fields, optional host capabilities, and explicit non-support for untested OCI engines.


- 2026-12-22: C's managed ingress API, default-deny project egress policy, safe proxy/overlay cleanup, and two-node acceptance script are integrated. The only current baseline release gate is executing the script on two participating Swarm nodes; cluster lifecycle automation, WireGuard, multi-ingress HA, and UDP/raw-socket policies are recorded as future capabilities.
- 2026-12-22: Added optional encrypted incremental ZFS raw send/receive replication with snapshot-GUID verification, read-only standby receive, bounded snapshot retention, and fenced promotion; added IPMI STONITH power-off and short-lived HMAC fencing proofs. These host adapters are opt-in and production failover remains gated on real BMC/ZFS/boot-fencing acceptance.
