# Node PKI and Enrollment

## Status

AEGIS now includes a self-hosted ECDSA certificate authority, identity-bound
node/controller certificates, one-time node enrollment tokens, certificate
verification, persistent revocation records, and signed CRL generation.
mTLS servers can enforce both CRL checking and SAN-to-message identity binding.

This is a self-hosted PKI foundation. Production operations still require external secret/passphrase management,
automated rotation, coordinated CRL reloads, and scheduled off-host backup
replication. Encrypted offline CA backup/restore is implemented; see
[PKI backup and recovery](PKI-BACKUP-RECOVERY.md).

## Identity model

Certificates carry a URI SAN:

- Node: `spiffe://aegis/node/<node_id>`
- Controller: `spiffe://aegis/controller/<controller_id>`

The common name must match the identity ID. Certificates include both client
and server authentication EKUs so nodes can authenticate outbound heartbeat
and acknowledgement requests and accept authenticated controller commands.
Node server certificates should also include the DNS/IP SANs used by
RemoteNodeEndpoint and control-plane URLs.

The node generates its own private key and CSR. The private key is encrypted
with a node-local passphrase and must never be uploaded to the control plane.
The CA signs the CSR only when its URI SAN and common name match the requested
registered node identity.

## Enrollment sequence

1. Register a node in NodeFleet. It begins in PENDING trust state.
2. An operator obtains a one-time bootstrap token for that node.
3. The node generates its private key and CSR locally with
   generate_identity_csr("node", node_id, passphrase=..., dns_names=(...)).
4. The node submits the CSR and bootstrap token to NodeEnrollmentService.
5. The service verifies the token, registration, CSR signature, common name,
   and URI SAN; it then issues a short-lived certificate.
6. The node stores the certificate beside its private key. The private key
   never leaves the node.
7. An operator separately approves the node in NodeFleet. Certificate
   enrollment does not grant workload execution authority.

Bootstrap tokens are random, stored only as SHA-256 hashes, expire after
60–3600 seconds, and are consumed atomically once. Enrollment does not
automatically approve a node.

## mTLS identity enforcement

Pass the CA's verify_peer_identity callback to both remote runtimes and the
control-plane gateway:

- RemoteNodeAgentRuntime: peer_identity_verifier=authority.verify_peer_identity
- RemoteTransportGateway: peer_identity_verifier=authority.verify_peer_identity

The node command and artifact endpoint then require the peer certificate URI
to match the signed controller identity. Control-plane heartbeat and
acknowledgement endpoints require the peer certificate URI to match the
signed node identity.

Pass the current CA CRL path to the corresponding server constructors:

- RemoteNodeAgentRuntime: controller_client_crl=authority.crl_path
- RemoteTransportGateway: node_client_crl=authority.crl_path

When configured, TLS rejects revoked client certificates before HTTP
application handling. Application-level certificate verification also checks
the CA signature, validity period, URI SAN, EKU, and revocation database.

## HTTPS bootstrap transport

The node's first certificate can now be obtained through the
`NodeEnrollmentHTTPServer` and `NodeEnrollmentHTTPClient` transport.

- The client verifies the enrollment server certificate against the configured
  CA and refuses plaintext HTTP.
- The node submits only its node ID, one-time bootstrap token, and PEM CSR to
  `POST /v1/enrollments/<node_id>`.
- The controller returns the signed node certificate and CA certificate.
  The node's private key is generated locally and is never sent.
- The endpoint accepts a bounded JSON body, does not log request bodies, uses
  `Cache-Control: no-store`, and consumes the bootstrap token atomically.
- Enrollment does not change the node's PENDING trust state. An operator must
  separately approve the node in NodeFleet.

`RemoteTransportGateway` can supervise this listener by receiving an
`enrollment_service=NodeEnrollmentService(...)` argument. The listener binds
to `127.0.0.1:9446` by default. To serve remote nodes, configure
`enrollment_host` to a private management-network interface and restrict
firewall access to the intended node network. Do not expose the bootstrap
endpoint to the public Internet. The gateway uses its configured TLS server
certificate and key for this listener.

Bootstrap-token issuance is an operator action. The interactive CLI uses the
persistent node registry and CA state, prompts for the CA passphrase without
putting it in process arguments, and emits the token once to stdout:

```powershell
python -m control_plane.pki_cli issue-token `
  --node-id worker-a `
  --fleet-state .\state\nodes.json `
  --pki-dir .\state\pki `
  --enrollment-db .\state\enrollment.sqlite `
  --ttl-seconds 900
```

The output is a single JSON record containing the one-time token and expiry.
Deliver it only through a trusted out-of-band channel; do not paste it into
shared chat, tickets, shell history, CI logs, or source control. The CLI
refuses to create a new CA when the configured key/certificate pair is absent,
and revoked nodes cannot receive tokens. The HTTPS enrollment endpoint still
does not provide a public token-issuing API.

## Rotation and revocation

Issue a new CSR/certificate using a fresh bootstrap token. Verify that the
new certificate is installed and that the node can establish mTLS before
revoking the old certificate. Revoke by certificate serial number, regenerate
the CRL, and restart/reload the mTLS server contexts so they load the new CRL.
The revocation database and CRL are persistent.

Node HMAC credentials remain an independent application-level authentication
layer; PKI supplements rather than silently replaces the existing signed
message protocol.

## End-to-end validation

`tests/test_pki_transport_integration.py` exercises a real local HTTPS command
listener and client using certificates issued by the AEGIS CA. The
`tests/test_enrollment_transport.py` suite exercises the bootstrap endpoint,
one-time token consumption, CSR identity rejection, and the node remaining
PENDING after certificate issuance. It verifies
that a controller certificate with the matching SPIFFE URI SAN is accepted,
that a certificate for a different controller identity is rejected even when
the request carries a valid HMAC envelope for the expected controller, and
that a revoked certificate is rejected by the application-level identity
verifier. This complements unit tests for CSR validation, one-time token
consumption, certificate issuance, rotation, and CRL generation.

## Operational security boundaries

- CA private key is encrypted at rest and stored with restrictive file
  permissions. Its passphrase must be supplied through a protected secret
  manager or operator-controlled secure mechanism.
- Back up the CA key, CA certificate, revocation database, and CRL securely.
  Loss of the CA key requires a controlled trust-root migration.
- Certificates are valid for at most 90 days; the default is 30 days.
- The implementation generates signed CRLs and supports supervised node
  renewal, atomic encrypted identity rotation, and live node-side TLS context
  reload. The controller gateway now reloads its acknowledgement, heartbeat,
  and renewal listener trust contexts after a successful authenticated
  renewal. OCSP, controller-certificate renewal, and multi-controller
  revocation consensus are not included.
- The CA currently uses a single trust root and a local SQLite revocation
  database. Multi-CA federation, HSM integration, and multi-controller
  revocation consensus are not included.
- Operators must separately approve nodes in NodeFleet. A valid certificate
  alone does not make a node trusted for scheduling or execution.

## mTLS certificate renewal transport

The controller can supervise a separate `NodeCertificateRenewalHTTPServer`
when `RemoteTransportGateway` receives an `enrollment_service`. It binds to
`0.0.0.0:9447` by default because remote nodes must reach it; restrict this
listener to the private management network with host firewall rules. It
requires a client certificate issued by the configured AEGIS CA and checks
the live revocation database during the request.

A node uses `NodeCertificateRenewalHTTPClient` with its currently installed
client certificate and private key to submit a new locally generated CSR to
`POST /v1/renewals/<node_id>`. The request body contains only the CSR. The
server obtains the old certificate from the TLS handshake, verifies that it
belongs to the requested node and is still valid, issues the replacement,
then revokes the old serial. A caller cannot substitute another certificate
through a JSON field.

Example:

```python
from control_plane.certificate_renewal_transport import (
    NodeCertificateRenewalHTTPClient,
)

client = NodeCertificateRenewalHTTPClient(
    "https://control-plane.internal:9447",
    server_ca="/etc/aegis/pki/ca-cert.pem",
    client_cert="/var/lib/aegis/pki/node-cert.pem",
    client_key="/var/lib/aegis/pki/node-key.pem",
    client_key_password=node_key_passphrase,
)
result = client.renew("worker-a", replacement_csr_pem)
```

The client validates the returned CA pin, certificate signature, node URI
identity, common name, validity interval, and CSR public key before returning
the replacement certificate.

**Lifecycle boundary:** `RemoteNodeAgentRuntime` can supervise the
`NodeCertificateRenewalAgent`, which persists encrypted key/certificate
generations atomically and reloads the node command listener plus outbound
heartbeat and acknowledgement client contexts. The controller gateway reloads
its node-client CA/CRL contexts after every CRL publication, including
operator-driven revocation. The gateway registers and unregisters its CA
listener with its own lifecycle. If a listener reload fails, the CA retains
the error in `crl_reload_errors` and the live peer-identity verifier still
rejects the revoked serial. Reloads affect future TLS handshakes; established
sessions remain open until they naturally close.
The two-node recovery test in `tests/test_certificate_renewal_transport.py`
renews independent nodes through one controller, verifies both revoked serials
are in the durable CRL, reopens the CA and enrollment database, restarts the
renewal listener, reconstructs both node agents, and confirms the new
identities remain active while old credentials are rejected. The full
runtime path is also covered by
`tests/test_remote_runtime_lifecycle_integration.py`: the supervised node
runtime renews its encrypted identity while running, preserves endpoint SANs,
continues heartbeat and acknowledgement traffic, and recovers command delivery
and acknowledgements after the controller gateway restarts without restarting
the node process.
