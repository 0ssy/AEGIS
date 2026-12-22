# Authenticated Node Certificate Renewal

## Purpose

AEGIS nodes can replace an expiring identity certificate over an already
authenticated mTLS session without requesting a second bootstrap token. This
is a renewal primitive for an enrolled node; it does not enroll an unknown
node, change its trust state, or grant workload authority.

## Security boundary

The caller must pass the certificate obtained from the TLS transport's
verified peer identity. It must never accept this value from an ordinary
request header, JSON body, query parameter, or caller-controlled metadata.
The mTLS renewal listener validates the peer at the TLS boundary against the
AEGIS CA and the CRL loaded at startup. The handler then obtains the actual
peer certificate from the TLS socket; it never accepts an old certificate in
the request body. The renewal service independently checks the live CA
revocation database, so a revocation after listener startup is still rejected.

The renewal service independently verifies that the supplied certificate:

- chains to the configured AEGIS CA;
- is currently within its validity interval;
- contains the exact `spiffe://aegis/node/<node-id>` identity URI;
- has the required client/server extended key usages; and
- has not been revoked.

The replacement CSR must prove possession of its private key and contain the
same node identity. The node generates and retains the replacement private key;
only its CSR is sent to the CA.

## API

```python
replacement_pem = enrollment.renew_authenticated_certificate(
    node_id,
    replacement_csr_pem,
    authenticated_peer_certificate_pem,
    valid_days=30,
)
```

Certificate validity is constrained by the CA issuance policy (1–90 days).
The operation does not require or consume a bootstrap token.

## Replacement ordering and concurrency

1. Verify the authenticated peer certificate and node identity.
2. Reject revoked fleet identities.
3. Re-check the peer certificate while holding the enrollment service lock.
4. Validate the replacement CSR and issue the replacement certificate.
5. Revoke the previous certificate and regenerate the signed CRL.
6. Return the replacement PEM to the authenticated caller.

Issuance happens before revocation. A malformed or mismatched CSR therefore
cannot revoke the node's still-valid certificate. The lock and second peer
verification prevent two concurrent renewals through the same service instance
from both replacing the same old certificate.

The node-side NodeCertificateRenewalHTTPClient authenticates the server,
presents the currently installed node certificate/key, and validates the
returned identity URI, issuer, CSR public key, and signature against the pinned
CA certificate. The node must stage the new encrypted private key locally
before requesting renewal, then persist the returned certificate and promote
the pair atomically. Retain the old pair until a fresh mTLS connection using
the replacement identity succeeds.

## Validation

`tests/test_pki.py` covers successful renewal without a bootstrap token,
revocation of the previous serial, rejection of a different node identity,
rejection of an already-revoked peer, failed CSR safety, and concurrent renewal.
`tests/test_certificate_renewal_transport.py` exercises a real local mTLS
server/client renewal and proves that replaying the old peer certificate is
rejected. The repository CI suite must pass on the exact pull-request head.

## Node-side renewal agent

`NodeCertificateRenewalAgent` checks the current certificate expiry and
starts renewal when the remaining lifetime falls within
`renew_before_days`. It uses the mTLS client above, creates the replacement
key locally, and stores immutable identity generations under an identity
directory. The active key/certificate pair is published by atomically replacing
one `current` symlink, avoiding a mixed pair during rotation. Files are
restricted to owner-only permissions and the new private key must match the
returned certificate before the generation is published.

The agent can run as a supervised loop with `run_forever(stop_event, ...)`.
It requests a configurable replacement validity (`valid_days`, bounded by the
CA to 1–90 days) and uses bounded exponential retry backoff with injectable
jitter. The
`on_identity_rotated(cert_path, key_path)` callback runs after the new
generation is durable. A durable `reload-required` marker is written before
the active symlink is switched. If the callback fails, the new generation
remains active because the old certificate has already been revoked; the
agent retries the callback on the next loop/call without attempting another
renewal. The marker is cleared only after the callback succeeds. If no callback
is configured, the marker remains as an operator-visible restart requirement.

Initial enrollment material must be installed into the generation layout with
`NodeCertificateRenewalAgent.install_initial_identity(...)`. Existing
deployments using flat certificate/key paths must migrate those files into
this layout before enabling the agent.

## Remaining integration work

The remote node runtime can supervise the agent and reload the node command
listener plus its outbound heartbeat and acknowledgement TLS clients after
rotation. It requires the active generation to match the configured client and
server identity pairs and accepts the key passphrase without persisting an
unencrypted key. See [remote runtime certificate renewal](REMOTE-RUNTIME-CERTIFICATE-RENEWAL.md).

Remaining work includes controller-side certificate renewal and full
live RemoteNodeAgentRuntime command/heartbeat/acknowledgement traffic during a
multi-node process restart. The two-node recovery test renews independent node
identities, verifies both old serials are present in the durable CRL, reopens
the CA and enrollment database, restarts the renewal listener, reconstructs
both node agents, and proves the new identities work while the old
certificates are rejected by the restarted controller.

## Coordinated control-plane CRL reload

When a `RemoteTransportGateway` is constructed with an enrollment service,
the gateway uses that authority's CA certificate and CRL for its node-facing
acknowledgement, heartbeat, and renewal mTLS listeners. A peer identity
verifier is mandatory and checks each presented node certificate against the
live CA revocation database.

The CA supports CRL listeners. Each successful revocation writes the new CRL
to disk, then notifies the registered gateway. The gateway rebuilds and swaps
the TLS context used for newly accepted connections on all three listeners.
Existing TLS sessions remain active and are not retroactively changed. If a
listener reload fails, the gateway reports a listener-specific error through
its configured error callback and the CA retains the failure in
`crl_reload_errors`. The revocation and CRL publication remain durable; the
live peer verifier still rejects the revoked serial even if a TLS context
reload failed.

The listener uses per-connection TLS wrapping so new handshakes pick up the
new context without rebinding the port. The gateway unregisters its CA
callback during orderly shutdown.
