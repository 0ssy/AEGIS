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

## Remaining integration work

This transport is not yet an automatic renewal agent. A production rollout
still needs node-side expiry monitoring and renewal scheduling, automated
atomic credential installation, coordinated TLS context/CRL reload across
running listeners and agents, retry/backoff, and multi-node recovery tests.
The server loads the CRL into its TLS context at startup; application-level
verification checks the live revocation database for every renewal request,
but other long-lived TLS listeners still need coordinated reload. Until those
pieces are implemented and validated, this is an authenticated renewal
transport, not a claim of fully automated fleet-wide certificate lifecycle
management.
