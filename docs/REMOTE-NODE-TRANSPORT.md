# Remote Node Command Transport

Status: implemented and tested as a mutually authenticated HTTPS command endpoint, signed command envelopes, and a remote inbox adapter. This is a transport foundation, not a complete production PKI or node-management service.

## End-to-end path

The control-plane outbox dispatcher can use `RemoteNodeInbox` as its node inbox adapter:

1. The dispatcher claims a durable outbox command.
2. RemoteNodeInbox verifies the live controller ID/epoch/lease supplied by the reconciliation service.
3. It allocates a persistent per-node sequence number and a fresh nonce/message ID.
4. CommandEnvelopeSigner creates a canonical HMAC-SHA256 signature over the complete command, key ID, nonce, message ID, sequence, and controller lease expiry.
5. NodeCommandHTTPClient sends the envelope over HTTPS using a client certificate.
6. NodeCommandHTTPServer requires a client certificate signed by its configured CA and enforces TLS 1.2 or newer.
7. NodeCommandReceiver validates controller credential identity, credential revocation/expiry, command deadline, controller lease, clock skew, HMAC signature, nonce/message/sequence replay protection, and the persistent controller epoch fence.
8. The receiver commits the command to the node-local SQLite inbox. NodeAgent later claims and executes it.
9. The outbox is acknowledged only after the node inbox confirms durable acceptance.

A retry uses a new transport message ID, nonce, and sequence while retaining the original command ID/idempotency key. Replay protection therefore rejects repeated transport envelopes while the inbox safely deduplicates delivery retries.

## Node configuration

The node endpoint requires:

- Server certificate and private key.
- CA certificate used to validate controller client certificates.
- A controller credential provider mapping controller ID + key ID to the HMAC secret.
- A durable replay guard, preferably SQLiteReplayGuard.
- SQLiteControllerFenceStore shared with the local node agent's current-controller callback.
- AgentCommandInbox for durable command acceptance.

Configure NodeAgent's `current_controller` callback to use `SQLiteControllerFenceStore.current()`. This makes the agent reject execution after the signed controller lease expires or a higher controller epoch is accepted.

## Control-plane configuration

The controller requires:

- A client certificate/key trusted by the node's CA.
- The node server CA certificate for hostname and chain verification.
- An AgentCredential whose identity matches the controller ID.
- SQLiteSequenceStore for persistent per-node sequence numbers.
- A live controller lease callback, such as `ReconciliationService.current_lease()`.

Provide a `RemoteNodeInbox` for each remote node to the existing outbox dispatcher. The outbox remains at-least-once; node inbox idempotency prevents duplicate command acceptance.

## Security boundaries

- TLS requires mutual certificate authentication; the client verifies the server CA and hostname.
- HMAC-SHA256 binds command content to a controller credential.
- Replay guard enforces nonce, message-ID, and monotonic sequence checks.
- A persistent controller fence rejects lower epochs and identity changes without an epoch increment.
- Commands remain declarative and allow-listed. No shell or arbitrary command execution is introduced.
- HTTP requests have a bounded body size and connection timeout.

The TLS client certificate is validated against the configured CA, while the HMAC credential binds the logical controller ID. This implementation does not yet map certificate subject/SAN identities to controller IDs or provide a production PKI enrollment and rotation workflow.

## Execution acknowledgement path

The node agent can now report terminal execution evidence back to the control plane:

1. NodeAgent persists SUCCEEDED, FAILED, or REJECTED in its local command inbox.
2. The terminal acknowledgement remains in a local unreported queue until delivery is confirmed.
3. Failed delivery attempts and next-attempt timestamps are persisted with exponential backoff.
4. NodeAcknowledgementHTTPClient signs the acknowledgement with the node credential and sends it over mTLS.
5. ControlPlaneAcknowledgementHTTPServer requires a trusted node client certificate.
6. NodeAcknowledgementReceiver validates node credential identity, revocation/expiry, acknowledgement age and clock skew, HMAC signature, and replay sequence.
7. SQLiteStateRepository checks that the acknowledgement matches the original staged command's node, workload, generation, controller epoch, and correlation ID before persisting it.
8. Duplicate delivery is idempotent. The node marks the local acknowledgement reported only after the control plane confirms durable acceptance.

The acknowledgement is execution evidence, not a complete runtime observation. It does not by itself prove that a service is healthy or reachable. Actual-state observation, health checks, and reconciliation against runtime telemetry remain separate capabilities.

## Node heartbeat and actual-state observations

Nodes can also send periodic signed heartbeats over mTLS:

- Heartbeats include node ID, send time, capabilities, bounded health metadata, and scoped actual workload observations.
- The node agent's `build_heartbeat()` collects workloads from runtimes that implement `list_managed_workloads()`; `send_heartbeat(sink)` sends the resulting contract. The caller is responsible for scheduling it.
- The Docker CLI adapter lists only containers carrying AEGIS ownership labels and the reporting node ID. New workload commands include their project scope, and the adapter persists that scope as a container label.
- The control-plane receiver verifies the node credential, credential status/expiry, timestamp age/skew, HMAC signature, nonce, message ID, and monotonic sequence.
- Actual-state updates replace only resources attributed to the reporting node while preserving observations from other nodes.
- A heartbeat that no longer reports a previously managed workload removes that node's old actual-state entry; desired state is not modified.
- The control plane persists the latest heartbeat sequence, timestamp, capabilities, and health metadata.

This provides observed-state input to reconciliation; it does not itself prove application health. Container state such as RUNNING is not equivalent to a successful health check, user-facing availability, or readiness.

## Explicit limitations

- The server is a library component; systemd/Windows service packaging and process supervision are not included.
- The default in-memory credential provider is for development. A production secret store, key rotation, revocation distribution, and bootstrap enrollment are required.
- No periodic idle-node heartbeat/telemetry channel, bidirectional streaming, certificate pinning, network discovery, or multi-region routing.
- Controller lease updates reach the node with signed commands; a separate authenticated heartbeat/lease-renewal channel is still required for long-lived idle nodes.
- Remote execution is at-least-once, not exactly-once. The node's runtime and command operations must be idempotent or recoverable.


## Remote inbox generation behavior

The node-local SQLite inbox is safe for concurrent command acceptance and
worker activity through a serialized connection boundary. It persists the
highest accepted generation for each project-scoped workload in the same
transaction as command acceptance. A delayed lower-generation command is
rejected before it can be queued. The node agent can use this inbox-backed
generation fence when it does not have a separate desired-state source.

This protects command ordering at the node boundary. It does not replace
authoritative desired state, cluster placement, remote artifact distribution,
or the production certificate-to-node identity enrollment workflow.
