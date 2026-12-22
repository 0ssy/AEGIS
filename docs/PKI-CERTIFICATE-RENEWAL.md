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
The TLS listener remains responsible for validating the peer certificate
against the configured CA and revocation policy before invoking renewal.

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

The node should install the replacement certificate/key pair atomically and
reconnect using the new identity material. It must retain the old material
until the replacement has been received and persisted safely.

## Validation

`tests/test_pki.py` covers successful renewal without a bootstrap token,
revocation of the previous serial, rejection of a different node identity,
and rejection of an already-revoked peer certificate. The repository CI suite
must pass on the exact pull-request head before this capability is merged.

## Remaining integration work

This service method is not an automatic renewal agent. A production rollout
still needs a transport endpoint that supplies the TLS-authenticated peer
certificate from the handshake, node-side expiry monitoring and renewal
scheduling, atomic credential installation, coordinated TLS context/CRL
reload, retry/backoff, and multi-node recovery tests. Until those pieces are
implemented and validated, certificate renewal is an available PKI primitive,
not a claim of fully automated fleet-wide certificate lifecycle management.
