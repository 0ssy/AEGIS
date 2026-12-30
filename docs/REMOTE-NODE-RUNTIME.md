# Remote Node Agent Runtime

## Status

The remote-node runtime composes existing mTLS transport primitives and the
local node executor into a single supervisor-neutral process. It is an
execution-node daemon library, not yet a complete cluster installer or a
production node enrollment workflow.

## Responsibilities

- Bind a node-specific HTTPS command listener that requires client
  certificates from the configured controller CA.
- Verify signed command envelopes, controller credentials, replay metadata,
  deadlines, and controller lease epochs.
- Durably accept commands into the node-local SQLite inbox.
- Execute commands through the hardened OCI adapter.
- Persist terminal acknowledgements and retry delivery to the control plane.
- Send signed node heartbeats and actual-state observations over mTLS.
- Persist command replay state, controller fencing, command inbox state, and
  outbound message sequences across process restarts.
- Use the inbox-backed project/workload generation fence when no separate
  desired-state callback is configured.

## Required configuration

RemoteNodeAgentRuntime requires:

- Stable node ID and data directory.
- Controller ID, key ID, and HMAC secret for inbound command verification.
- Node key ID and HMAC secret for outbound heartbeat and acknowledgement signing.
- Control-plane acknowledgement and heartbeat HTTPS URLs and CA certificate. They may be separate listener addresses/ports.
- Node client certificate/key for outbound mTLS.
- Node server certificate/key and controller client CA for inbound mTLS.
- A reachable Docker-compatible OCI daemon.

The runtime exposes the command listener address through its address property.
The owner is responsible for process supervision, certificate provisioning,
firewall rules, and safe distribution of credentials.

## Security model

The command endpoint requires mutual TLS and additionally verifies an HMAC
signature over the command envelope. The controller lease is persisted and
fenced by epoch. Replay protection and the node-local inbox make delivery
idempotent at acceptance. Terminal execution acknowledgements and heartbeat
observations are separately signed and sent through authenticated HTTPS.

The credential provider for controller commands is in-memory in this initial
composition. The caller supplies the HMAC secrets at construction time. This
is not a production secret-management or PKI enrollment system. Certificate
SAN/subject binding to logical node IDs, credential rotation, revocation
distribution, and automated enrollment remain outstanding.

## Operational boundaries

- The remote node requires the OCI image to be preloaded locally. AEGIS does
  not yet distribute build artifacts or OCI image archives to remote nodes.
- Workloads are network-isolated by default unless a project/overlay network
  provider is configured. TCP ingress ports are published through the managed
  Docker ingress relay by default; configure `ingress_relay_context_path` or
  inject `ingress_relay_provider` for packaged deployments. Relay failures fail
  closed and never fall back to direct container publishing. See
  `LOCAL-INGRESS-RELAY.md` for identity, migration, and TCP-only limitations.
- Project secret references fail closed unless a secret resolver is supplied;
  this runtime does not provision or synchronize project secrets.
- The control-plane side must expose the mTLS acknowledgement and heartbeat
  endpoints and configure a RemoteNodeInbox for this node before end-to-end
  remote execution is available.
- The runtime is supervisor-neutral. systemd, Windows Service, container
  service packaging, upgrade orchestration, and daemon health management are
  not included.
- Workload execution is at-least-once and depends on idempotent runtime
  operations; exactly-once side effects are not promised.

## Validation

The tests in tests/test_remote_runtime.py validate component composition,
required credentials, lifecycle idempotency, and safe shutdown behavior.


## OCI artifact uploads

The node command HTTPS listener also exposes POST /v1/artifacts. It requires
the same mutual-TLS controller client certificate and a separately signed
artifact envelope. The receiver verifies the controller credential, target
node, immutable image ID, archive SHA-256, byte length, replay sequence, and
configured maximum archive size. It streams to a private temporary directory,
imports with DockerCLIAdapter.load_artifact, verifies the resulting image ID,
and removes the archive after processing.

The node must have sufficient free disk space for the temporary archive and
the imported image. Resumable uploads and crash-orphan cleanup are not yet
implemented.


## Controller lease renewal and command fencing

The controller heartbeat endpoint may return the current elected controller
identity, epoch, and lease expiry. LocalControlPlaneRuntime attaches its
durable scheduler lease provider to RemoteTransportGateway automatically.
A standalone gateway must be configured with a controller_lease_provider.

RemoteNodeAgentRuntime stores each authenticated lease renewal in its durable
SQLiteControllerFenceStore. New command execution is permitted only while
that controller lease remains live. If heartbeat renewal fails and the lease
expires, NodeAgentService:

1. Continues attempting authenticated heartbeats with bounded backoff.
2. Blocks new command polling and execution.
3. Leaves already-running workloads and their restart policies unchanged.
4. Reports command-processing-fenced state in its next successful heartbeat.
5. Resumes command processing only after a fresh authenticated controller
   lease is received.

This is command-plane fencing, not workload shutdown or automatic failover.
AEGIS must preserve already-running workload continuity during a control-plane
outage. A node that is unreachable or cannot be proven stopped is not
considered safe to reschedule elsewhere. Automatic node-loss migration remains
disabled until storage ownership, fencing, and recovery semantics are proven.
