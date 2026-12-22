# Durable Node Fleet and Trust-Gated Heartbeats

## Status

The first distributed-infrastructure integration increment adds a durable fleet
membership facade over the existing node registry and connects it to the
existing authenticated heartbeat receiver. It is not, by itself, a complete
multi-node cluster runtime or production PKI enrollment system.

## Membership lifecycle

1. A node is registered with a stable node ID, declared capabilities, metadata,
   and a fingerprint derived from its HMAC credential secret.
2. Registration leaves the node in PENDING trust and UNKNOWN health.
3. An operator explicitly approves the node before it can publish trusted
   heartbeat evidence.
4. The heartbeat path verifies that the credential belongs to the claimed node,
   that the node is trusted, and that its credential fingerprint matches the
   registered identity.
5. Only then is the existing signed heartbeat receiver allowed to validate
   signatures, replay sequence, timestamp, and actual-state ownership, and
   persist heartbeat/actual-state data.
6. Revocation is terminal for that registry record and blocks subsequent
   heartbeat acceptance.
7. A liveness sweeper marks trusted nodes OFFLINE when their last accepted
   heartbeat exceeds the configured timeout.

## Persistence and concurrency

NodeStateStore atomically persists the registry snapshot. NodeFleet serializes
trust transitions and heartbeat acceptance under one re-entrant lock, so a
revocation performed through the fleet service cannot race an accepted
heartbeat. The registry reloads persisted ONLINE nodes as OFFLINE after a
control-plane restart because liveness must be re-established.

## Credential fingerprint boundary

The fingerprint is SHA-256 over the HMAC secret bytes. This prevents a
different credential from silently taking over a registered node ID. It is
not a certificate fingerprint and does not bind the TLS peer's SAN/subject to
the logical node ID. Production certificate enrollment, certificate-to-node
identity binding, rotation, revocation distribution, and protected credential
storage remain required security work.

## Tests

The tests in tests/test_fleet.py cover pending-node rejection, credential
mismatch, trusted heartbeat acceptance, revocation, stale-node detection,
durable membership across restart, HTTP receiver integration, monitor callbacks,
and invalid monitor intervals.

## Operational limitations

- The registry currently persists as an atomically replaced JSON snapshot.
  It is suitable for a single control-plane process, not concurrent
  multi-controller writes or replicated consensus.
- FleetHeartbeatReceiver is the adapter to pass into the existing mTLS heartbeat
  HTTP server; it enforces pending/revoked/fingerprint checks before the signed
  heartbeat receiver can persist observations.
- NodeFleetMonitor provides a supervisor-neutral liveness loop and an offline
  callback. The runtime composition must own its lifecycle and alert handling.
- The remote mTLS command, acknowledgement, and heartbeat HTTP components
  remain reusable transport primitives. This increment does not yet configure
  a complete remote node daemon or cluster installer.
