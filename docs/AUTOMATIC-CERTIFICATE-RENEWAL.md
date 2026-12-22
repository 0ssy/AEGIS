# Automatic node certificate renewal

## Node runtime configuration

Automatic renewal is opt-in. Configure the remote node runtime with:

```python
from control_plane.remote_runtime import RemoteNodeAgentRuntime

runtime = RemoteNodeAgentRuntime(
    # Existing node/controller/runtime settings...
    certificate_renewal_url="https://control-plane.example:9447",
    node_identity_passphrase=LOAD_FROM_A_SECRET_STORE,
    renew_before_days=10,
    renewal_interval_seconds=300,
    renewal_max_backoff_seconds=3600,
)
```

The initial `node_client_cert` / `node_client_key` and
`node_server_cert` / `node_server_key` must contain the same node identity
certificate and encrypted private key. The passphrase must be at least 16
bytes. The identity certificate must be valid for the node's SPIFFE-style
identity URI and issued by the configured control-plane CA.

On first startup the runtime seeds `data_dir/identity/generations` and
atomically switches `data_dir/identity/current` to the initial generation.
The node server, heartbeat client, acknowledgement client, and renewal client
all use that same active generation.

## Renewal and reload behavior

- The renewal worker checks certificate expiry at the configured interval.
  It starts renewal when the certificate has at most `renew_before_days`
  remaining.
- It creates a new encrypted private key and CSR, then renews over mTLS using
  the currently installed identity.
- The replacement certificate is checked for node identity, CA signature,
  validity, and CSR public-key match.
- Certificate and key are written into an immutable generation directory with
  restrictive permissions. A single atomic `current` symlink switch publishes
  the pair together.
- A durable `reload-required` marker is written before the symlink switch.
  If the process exits during reload, the next worker pass retries the reload
  against the already-installed generation; it does not renew again using the
  now-revoked certificate.
- The node runtime reloads the command-server TLS context and both outbound
  mTLS client contexts.
- The controller renewal endpoint invokes the gateway's CRL reload callback.
  The gateway reloads the heartbeat, acknowledgement, and renewal listeners.
  If a reload fails after issuance, renewal remains successful but the
  pending-CRL flag is retried by the gateway's background worker.
- Transient renewal errors use exponential backoff with jitter, capped by
  `renewal_max_backoff_seconds`.

Old identity generations are retained. They are not automatically deleted;
cleanup must be a separate, audited operation after confirming the new
identity is active everywhere.

## Controller requirements

Compose `RemoteTransportGateway` with the same `NodeEnrollmentService` /
`NodeCertificateAuthority` that owns the node CA and CRL. The gateway defaults
the node CRL path from the enrollment authority when `node_client_crl` is not
provided. A successful renewal triggers coordinated CRL reload across the
controller's mTLS listeners.

## Failure and recovery boundaries

- An already-expired node certificate cannot authenticate a renewal request;
  renew before expiry and monitor the worker's `on_error` callback.
- The node's identity private key is encrypted at rest in the generation
  directory. Keep the passphrase in an external secret store.
- The CA private key, offline CA backup, and CA recovery process remain
  separate controls; node renewal does not back up or rotate the CA key.
- This worker reloads AEGIS-managed node TLS contexts. Any external proxy,
  sidecar, or custom transport using the old files must provide its own reload
  callback.
- The agent does not silently fall back to the revoked identity after a
  replacement has been issued.
