# AEGIS security threat model and operational controls

**Scope:** local-first AEGIS control plane, node agents, mTLS transport, scoped
RBAC, OIDC bearer/browser authentication, provider adapters, operational
evidence, and encrypted backup workflows.

**Status:** engineering threat model for the implemented local deployment
profile. This document is not an independent penetration-test report, formal
security certification, or proof that an internet-exposed deployment is safe.

## 1. Assets and security objectives

| Asset | Security objective |
|---|---|
| API bootstrap bearer and API credentials | Confidentiality, expiry, revocation, least privilege |
| OIDC signing keys, PKCE verifier, state, session and CSRF secrets | Validate identity; prevent replay, fixation and cross-site requests |
| Node credentials, private keys and mTLS certificates | Authenticate node/controller identity; support rotation and revocation |
| Desired state and workload commands | Prevent unauthorized mutation, replay and stale-controller execution |
| Persistent volumes, snapshots and backups | Confidentiality, integrity, tenant isolation and recoverability |
| Audit and operational evidence | Append-only application semantics, integrity verification and provenance |
| Provider adapters and operation ledger | Prevent credential leakage, duplicate side effects and quota bypass |
| Tenant/project resources | Prevent cross-scope reads, writes and lifecycle actions |

## 2. Trust boundaries

1. **Browser to control plane:** HTTPS reverse proxy/public origin is mandatory
   for browser OIDC. Session cookies are Secure, HttpOnly and SameSite=Lax;
   the CSRF cookie is Secure and SameSite=Strict. Unsafe cookie-authenticated
   requests require the matching CSRF header and server-side session binding.
2. **Identity provider to control plane:** authorization-code + S256 PKCE,
   random state/nonce, one-time shared SQLite transaction consumption, HTTPS
   token exchange, signed RS256 ID-token verification, issuer/audience/expiry
   checks and nonce binding. OIDC group claims do not grant AEGIS roles.
3. **Controller to node:** signed command/heartbeat envelopes, credential
   checks, replay protection, freshness limits, controller fencing and mTLS.
   The peer-certificate identity verifier must be configured to bind the
   certificate to the signed node/controller identity.
4. **Control plane to provider adapter:** adapter health output is recursively
   redacted; external endpoints require HTTPS and cannot embed URL credentials.
   Provider lifecycle operations are recorded before side effects.
5. **Tenant to tenant:** RBAC decisions use explicit project scopes. Provider
   operation execution/history/reconciliation must carry and verify a scope.
6. **Host filesystem/database:** SQLite stores contain authorization, sessions,
   operation state and evidence. Protect the data directory with host access
   controls and encrypted storage; database integrity triggers are not a
   substitute for filesystem protection or off-host backups.

## 3. Threats and mitigations

| Threat | Implemented mitigation | Residual requirement |
|---|---|---|
| Stolen API token | SHA-256 digest at rest, expiry/revocation, scoped RBAC, audit | Rotate bootstrap token; secure host and backups |
| Privilege escalation | Deny-by-default roles, scoped authorization and denial audit | Complete resource-by-resource tenant isolation review |
| OIDC login CSRF/replay | PKCE S256, state cookie binding, atomic one-time state, nonce verification | Configure real IdP and trusted HTTPS reverse proxy; test provider-specific behavior |
| Session theft/fixation | Opaque random token, hash at rest, server-side expiry/revocation, HttpOnly cookie | TLS termination, session monitoring and incident response |
| Cross-site request forgery | SameSite cookies and server-side CSRF token plus request header | Front-end must send X-AEGIS-CSRF for every unsafe cookie-authenticated request |
| Forged/replayed node messages | Signed envelopes, credential expiry/revocation, nonce/sequence replay guard, mTLS | Provision unique credentials and enforce certificate identity verification |
| Stale controller command | Durable controller epoch/lease fencing and deadline checks | Test failover/fencing against real node failure scenarios |
| Audit tampering | Append-only triggers, hash chain, verification, signed Ed25519 checkpoints | Off-host WORM export, key custody and restore drills are not yet configured |
| Provider credential disclosure | HTTPS endpoint policy and recursive health-result redaction | Review every adapter's logs, exceptions and telemetry before enabling it |
| Duplicate provisioning after crash | Durable idempotency ledger, quota reservation and RUNNING state | Reconcile against provider-observed state; never blindly replay RUNNING operations |
| Cross-project provider access | Scoped RBAC and scope-filtered operation history/reconciliation | Complete isolation tests for every resource and API route |
| Malformed telemetry / false causality | Integrity-checked evidence, typed SLI counters, advisory dependency impact and SLO results | Instrument all services; calibrate SLOs; validate data quality and false positives |
| Unsafe autonomous remediation | Intelligence outputs are ADVISORY_ONLY; no automatic execution path | Separate approval, bounded action policy, rollback and independent verification before enabling |

## 4. Required local deployment profile

- Bind the unauthenticated local HTTP API only to loopback; do not expose port
  8765 directly to a network.
- If browser SSO is enabled, publish it only behind a TLS 1.2+ reverse proxy
  with a fixed HTTPS origin. Configure the OIDC redirect URI exactly as
  `https://YOUR_ORIGIN/auth/oidc/callback`; configure the same shared SQLite
  database for transaction and session storage on every API worker.
- Configure an actual OIDC issuer, audience, HTTPS JWKS URI, authorization
  endpoint and token endpoint. Provision scoped AEGIS RBAC grants separately
  for every principal.
- Configure node/controller mTLS certificates, a trusted CA, certificate
  identity verification and CRL checks. Use unique credentials per node.
- Keep the AEGIS data directory private to the service account and on encrypted
  storage. Protect database files, WAL files, backups, private keys and
  configuration secrets with equivalent permissions.
- Configure encrypted backup keys and an off-host backup destination before
  relying on backups for disaster recovery.
- Do not register a real external provider until its adapter has passed
  conformance, credential-isolation, quota, idempotency, failure and recovery
  tests against a non-production account.

## 5. Incident and recovery procedures

### Suspected API credential compromise
1. Revoke the affected API credential.
2. Issue a replacement with the minimum required scope and expiry.
3. Review authorization audit events and the audit-chain verification result.
4. Rotate the bootstrap credential if it may have been exposed.
5. Preserve the host and database evidence before cleanup.

### Suspected node credential compromise
1. Revoke the node credential and certificate.
2. Publish the updated CRL and reload the mTLS listener trust context.
3. Verify that the node cannot submit heartbeats or accept commands.
4. Re-enroll it with a new unique credential and confirm identity binding.

### Interrupted provider operation
1. List RUNNING operations for the affected project scope.
2. Do not retry with a new key until provider state is inspected.
3. Use `provider-reconcile` only when the adapter implements authoritative
   provider-side verification. UNKNOWN must remain unresolved for manual review.
4. Preserve the operation ledger and provider-side evidence.

### Suspected audit or evidence tampering
1. Stop destructive operations and preserve the database/WAL files.
2. Verify the full audit chain and signed checkpoint against a separately
   protected public key.
3. Verify operational evidence digests and dependency-edge references.
4. Restore from a known-good backup only after preserving the affected state.

## 6. Explicitly unclosed release gates

The following cannot be truthfully marked complete by unit tests alone:

- Independent penetration test, fuzzing and security review by a separate party.
- External/WORM audit retention and independent signing-key custody.
- Live identity-provider onboarding, certificate-backed federation and
  production reverse-proxy acceptance.
- Full tenant isolation verification across every AEGIS resource/API surface.
- Real external cloud provider adapters, cloud-account credentials, billing,
  quotas, failure-domain isolation and operational support.
- Production telemetry coverage, forecast calibration and approved remediation
  with rollback.

Until those gates are completed, the supported target is a controlled,
single-node/local-first AEGIS deployment with optional configured mTLS remote
nodes—not an internet-exposed multi-tenant managed hosting service.
