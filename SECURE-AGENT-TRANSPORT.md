# Secure Node-Agent Transport Boundary

This increment adds an authenticated node-agent envelope boundary for local and self-hosted AEGIS deployments.

## Implemented

- `SignedAgentEnvelope` carries a versioned `NodeAgentMessage`, key identifier, nonce, expiry, and signature.
- `HmacEnvelopeSigner` signs a canonical JSON representation with HMAC-SHA256 and verifies tamper resistance.
- `CredentialProvider` and `InMemoryCredentialProvider` define injectable credential lookup and revocation. The in-memory provider is explicitly a development backend.
- `SecureNodeAgentTransport` validates credential status, envelope expiry, signature, nonce replay, and then delegates trust, identity, sequence, contract, and duplicate checks to the existing boundary.
- `ReplayGuard` bounds its nonce cache.
- `new_credential` creates development credentials with expiry.

## Boundaries

This is a real authenticated protocol abstraction, but it is not a network server. It does not open sockets, provide mutual TLS, distribute keys, or execute commands. HMAC provides symmetric message authentication; deployments requiring asymmetric identity, certificate authorities, hardware-backed keys, or remote key rotation must supply those providers before production claims are made.

The secure transport authenticates envelopes and preserves the existing authority boundary. Authentication does not imply ownership, workload authority, approval, or permission to execute arbitrary commands. The next runtime increment must add an allow-listed operation protocol and independent authorization checks.
