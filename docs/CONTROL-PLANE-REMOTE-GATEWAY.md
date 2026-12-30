# Control-Plane Remote Transport Gateway

## Status

RemoteTransportGateway composes the controller-side mutual-TLS acknowledgement
and heartbeat endpoints, persistent replay/sequence stores, fleet trust gates,
and per-node RemoteNodeInbox command adapters. It is the controller transport
counterpart to RemoteNodeAgentRuntime.

## Configuration model

The gateway requires:

- The shared SQLite state repository used by reconciliation.
- A persistent NodeFleet with each remote node explicitly registered and
  approved.
- A CredentialProvider containing the node's HMAC credentials.
- The controller's AgentCredential used to sign outbound command envelopes.
- A live controller lease callback returning controller ID, epoch, and lease
  expiry.
- A server certificate/key and CA for validating remote node client
  certificates.
- A controller client certificate/key trusted by each remote node's command
  listener.
- A RemoteNodeEndpoint per remote node, containing its HTTPS command URL and
  server CA.

The acknowledgement and heartbeat listeners can use separate addresses and
ports. Configure each remote node's RemoteNodeAgentRuntime with matching
acknowledgement_url and heartbeat_url values. The remote command URL belongs
to the endpoint record.

## Trust and data flow

- Outbound commands are signed with the controller credential, fenced against
  the live controller lease, and delivered through mTLS to the selected node.
- Terminal acknowledgements are accepted only from registered, approved,
  non-revoked nodes whose credential fingerprint matches fleet membership.
- Heartbeats pass through the same fleet trust gate before the signed heartbeat
  receiver can persist health and actual-state observations.
- Node liveness is monitored by NodeFleetMonitor. Nodes whose last accepted
  heartbeat exceeds the configured timeout are marked OFFLINE.
- A remote node must be TRUSTED before inbox_for_node returns its transport.
- A local inbox resolver may be supplied so one gateway can route both local
  and remote nodes.

## Persistence and failure behavior

Replay guards and per-node outbound command sequences use file-backed SQLite.
Command delivery remains at-least-once. Node-local inbox idempotency and
controller fencing prevent duplicate acceptance and stale-controller
execution. A transport failure is returned to the durable control-plane
outbox for retry; the gateway does not silently convert remote delivery
failures into success.

Heartbeat and acknowledgement listeners use independent replay guards. Remote
nodes keep independent persistent outbound sequence lanes for those endpoints,
so a stalled heartbeat connection does not block command acknowledgement.
During node certificate rotation, the gateway reload callback updates the node
command listener and both outbound client identities after the new immutable
generation is published. The gateway rejects revoked node certificates during
TLS negotiation and verifies the authenticated node identity before accepting
heartbeat or acknowledgement data. Restarting the gateway creates fresh TLS
listeners from its configured controller identity and the current node CA/CRL.

The liveness monitor reports failures through the optional on_error callback.
An optional on_offline callback can notify a scheduler or operator workflow.
The caller owns gateway lifecycle and must start/close it alongside the
control-plane runtime.

## Security boundaries and limitations

- CredentialProvider is supplied by the application; the gateway does not
  issue, rotate, or revoke PKI certificates.
- NodeFleet's HMAC-secret fingerprint is an interim credential identity
  binding, not certificate SAN/subject binding.
- Node enrollment, certificate rotation, protected secret storage, and
  revocation distribution remain required production security work.
- This gateway does not distribute OCI artifacts. Remote nodes must already
  have the immutable image ID referenced by a command.
- The gateway does not implement cross-node networking, storage, failover
  scheduling, or rolling deployment semantics.
- The controller lease callback must return a live, fenced lease from the
  authoritative scheduler. Do not substitute a static controller ID/epoch.

## Validation

tests/test_remote_gateway.py covers endpoint validation, approved-node routing,
local fallback, pending-node rejection, and idempotent gateway lifecycle.
tests/test_fleet.py covers the heartbeat and acknowledgement trust adapters.


## Remote artifact distribution

Each RemoteNodeEndpoint also serves as the base URL for the signed artifact
client. The gateway streams OCI archives over the same node mTLS listener and
requires the target to be TRUSTED and ONLINE. The node verifies controller
HMAC metadata, replay sequence, archive size/checksum, and the immutable image
ID after import.

DeploymentService uses the gateway distributor only after a successful local
build. It does not commit desired state or dispatch the workload command until
the remote node returns a matching import receipt. Transfer failure leaves
desired state unchanged and is surfaced as ARTIFACT_DISTRIBUTION_FAILED.
