# AEGIS workstreams F, G, and H — integrated implementation record

This is an acceptance ledger, not a completion claim. A workstream remains
IN PROGRESS until implementation, integration, tests, security review,
operational acceptance, and documentation evidence all pass.

## F — Security and identity

### First implementation increment
- Durable SQLite role bindings with explicit resource scopes.
- Least-privilege viewer, developer, operator, security administrator, and
  organization administrator roles.
- Explicit grant/revoke and deny-by-default authorization decisions.
- Append-only audit records protected by database update/delete triggers and
  a SHA-256 hash chain with a verification routine. Verification streams the
  complete log in bounded batches (not only the first 10,000 records) and
  fails closed when an event payload is malformed. Regression coverage
  tampers with an event after record 10,000 and injects malformed JSON.
- Every authorization allow and denial is recorded.
- The HTTP API now enforces permission checks when an AuthorizationStore is
  configured, returning 403 for denied actions.
- Authenticated IAM API and CLI endpoints list, grant, and revoke scoped roles.
- API tokens are stored as SHA-256 digests, support expiry and revocation, and
  authenticate requests as the token's principal.
- Optional RS256 OIDC bearer-token verification validates the exact issuer,
  API audience/authorized party, signature, key ID, expiry, issue time, not-before
  time and configured maximum lifetime. JWKS are fetched only from configured
  HTTPS endpoints, cached with bounded lifetime, and refreshed for unknown key
  IDs. Optional MFA enforcement checks signed `amr`/`acr` claims. OIDC subjects
  map to stable opaque principal IDs; all permissions still come from AEGIS
  scoped RBAC, never untrusted identity-provider group claims.
- The local runtime provisions a durable IAM store and registers its single
  bootstrap bearer token to an organization-administrator principal.
- Project resource paths are mapped to project scopes; cross-project denial
  has an HTTP integration test.

### Remaining acceptance work
- Bind authenticated human/service principals to API, CLI, dashboard, SDK,
  node identity, and developer-platform operations.
- Organization/tenant ownership and isolation tests for every resource type.
- Identity-provider provisioning/lifecycle and service identity federation;
  policy-as-code,
  policy versioning, break-glass, separation of duties, and service federation.
- External/WORM audit export, key-backed signatures, tamper and restore drills.
- Secret access authorization, redaction review, threat model, penetration,
  fuzz, dependency and supply-chain tests.

## G — Intelligence and autonomous infrastructure operations

### First implementation increment
- Durable operational evidence records with canonical SHA-256 integrity digests.
- Deterministic evidence-linked assessments across health, capacity, and deployment.
- Findings and next steps trace back to stored evidence IDs.
- Assessment authority is ADVISORY_ONLY: it cannot approve or execute remediation,
  issue commands, or bypass authorization.
- The local runtime now records node health, project deployment and resource
  capacity evidence from authenticated local-node heartbeats, with explicit
  CPU-load and free-capacity thresholds. Authenticated remote mTLS heartbeats
  feed the same evidence pipeline; validated per-service SLI counters are
  ingested with node and transport provenance and can be evaluated separately.
- The mTLS heartbeat listener emits a callback only after signature, credential,
  replay, freshness and peer-certificate validation, and only for a newly
  accepted heartbeat. The local runtime wires this callback into the same
  evidence pipeline for remote nodes, preserving the reporting node identity
  and an explicit `authenticated-mtls-remote-node-heartbeat` provenance tag.
- Authenticated HTTP endpoints accept typed evidence and return assessments;
  CLI commands expose evidence ingestion and assessment retrieval.
- Evidence-backed service dependency DAG with subject isolation,
  integrity-checked dependency evidence, append-only evidence/edge records,
  serialized cycle checks, deterministic graph reads and transitive
  potential-impact tracing. Authenticated graph/impact
  endpoints return `POTENTIAL_DEPENDENCY_IMPACT` with `ADVISORY_ONLY`
  authority; they do not claim causation or execute remediation.

### Remaining acceptance work
- Ingest real telemetry, heartbeats, desired/actual state, deployment events,
  storage/network health, and provider usage through versioned adapters.
- Causal correlation across infrastructure resources, including telemetry
  from real remote nodes and external providers.
- Deployment-risk scoring, anomaly feedback and model evaluation. Request-based
  SLO/error-budget evaluation and a deterministic linear capacity-trend
  forecast are now implemented over integrity-checked SLI/capacity evidence;
  instrumentation coverage, forecast calibration and live telemetry acceptance
  remain required.
- Policy-authorized remediation plans, independent approval, bounded execution,
  post-action verification, rollback, and operational memory.
- Data-quality, drift, false-positive, adversarial-input, and outage acceptance.

## H — Provider ecosystem and AEGIS-managed hosting

### First implementation increment
- Durable provider catalogue and explicit capability declarations.
- Capability-based provider filtering.
- Provider adapter protocol and non-destructive health/conformance check.
- Conformance output redacts common credential fields and records that no
  provisioning occurred.
- Provider descriptors reject embedded URL credentials, query strings and
  fragments. Non-loopback provider endpoints must use HTTPS; plain HTTP is
  limited to loopback development endpoints. The OpenAPI contract documents
  immutable provider IDs and HTTP 409 on attempted replacement.
- Authenticated provider catalogue list/register endpoints and CLI workflows
  are integrated into the control plane.
- Each local runtime registers an `aegis-local` provider adapter backed by the
  existing deployment service and volume/snapshot/backup operations. Its
  conformance check is refreshed after runtime startup and exposed through an
  authenticated health endpoint and CLI command. The provider is registered
  only after the controller lease is acquired.

### Remaining acceptance work
- Production local/self-managed adapters for compute, storage, networking,
  ingress, snapshots, encryption, usage and cost.
- External adapters and credential isolation/rotation.
- Durable local volume provision/deprovision operations with idempotency keys,
  quota admission, a persistent operation ledger, restart-visible RUNNING
  operations, provider-observed recovery for volume operations, and scoped
  authenticated API/CLI history. External cloud reconciliation, billing,
  support and provider failure isolation remain open.
- Cross-provider portability and conformance test suite.
- AEGIS-operated hosting needs real infrastructure, isolation, monitoring,
  backup, incident response, billing, capacity planning, and runbooks.
  A provider catalog is not a hosting service.

## Security documentation

The engineering threat model, trust boundaries, implemented mitigations, residual risks and local deployment controls are documented in [THREAT-MODEL-F-G-H.md](THREAT-MODEL-F-G-H.md). It explicitly separates local deployment acceptance from independent penetration testing and external managed-hosting readiness.

## Release gates
Each workstream requires focused and full regression tests; API/CLI/SDK
integration; restart, concurrency, corruption, denial and failure tests;
security review; reproducible acceptance evidence; complete runbooks; and
green CI on the exact PR head and merge commit.

**Current status: F, G, and H are IN PROGRESS.** Do not change these statuses
until every listed release gate is evidenced and reviewed.


## Change log

- 2026-12-23: Fixed complete audit-chain verification beyond the former
  10,000-event cap; malformed event JSON now fails verification closed.
  Added regression coverage for a 10,005-event chain and tampering beyond the
  old cap. Hardened provider endpoint validation against embedded credentials,
  query/fragment leakage and remote plaintext HTTP. Added a Windows/PowerShell
  and Docker/Linux local acceptance lab guide at
  [FGH local acceptance lab](FGH-LOCAL-ACCEPTANCE-LAB.md). Exact-head CI is
  pending; F/G/H remain IN PROGRESS and external release gates remain open.

- 2026-12-23: Added Ed25519 audit-chain checkpoint signing and verification,
  including rejection of tampered checkpoints, wrong public keys, non-Ed25519
  signing keys, malformed anchors and corrupted source audit chains. This
  provides cryptographic anchoring material but does not itself provide
  external WORM storage or key custody.

- 2026-12-23: Added strict RS256 OIDC bearer-token verification and optional
  HTTP API authentication integration, including wiring through
  `LocalControlPlaneRuntime`. OIDC identities are mapped to opaque principals
  and remain subject to scoped RBAC. The exported `oidc_principal_id(issuer,
  subject)` helper lets administrators provision scoped roles for an external
  subject without storing the raw subject as the principal ID. MFA claim
  enforcement is configurable. Browser SSO authorization-code flow now has shared state, session and CSRF
  primitives; live IdP, reverse-proxy, and external identity-provider lifecycle
  acceptance remain open gates.

- 2026-12-23: Added evidence-backed service dependency DAGs, cycle rejection,
  evidence-integrity checks, authenticated graph/impact endpoints, OpenAPI
  documentation and tests for transitive impact tracing. Impact results remain
  advisory and are not proof of root cause.

- 2026-12-23: Hardened dependency graph writes with SQLite immediate transactions
  to prevent concurrent opposite-edge cycle races. Operational evidence and
  dependency edges now reject ordinary update/delete operations; integrity
  checks still detect offline tampering that bypasses database triggers.


- 2026-12-23: Added an isolated OIDC authorization-code flow primitive with
  S256 PKCE, cryptographically random state and nonce, one-time state
  consumption, bounded transaction lifetime, browser-state comparison,
  authorization-code exchange, strict signed ID-token verification through
  the configured OIDC verifier, and nonce binding. The flow now supports a shared SQLite transaction store with atomic one-time
  state consumption, opaque server-side sessions, hashed session and CSRF
  secrets, Secure/HttpOnly/SameSite cookies, CSRF validation on unsafe requests,
  bounded session expiry and logout revocation. Routes require an HTTPS public
  origin and explicit shared-store configuration. Identity-provider provisioning
  and service federation remain open. Automated tests cover PKCE
  parameters, replay, expiry, browser-state mismatch, nonce mismatch,
  missing ID token, and endpoint policy.

- 2026-12-23: Provider conformance health details are now recursively
  sanitized before they can reach API/CLI output. Nested credential, token,
  password, private-key, API-key, client-secret, access-key and authorization
  fields are redacted; non-JSON-compatible adapter values fail closed rather
  than reaching response serialization. Regression tests cover nested secret
  fields and unsupported values.

- 2026-12-23: Integrated accepted, non-duplicate mTLS remote-node heartbeats
  into operational evidence ingestion. The heartbeat HTTP server now exposes
  a validated callback after cryptographic and replay checks; runtime evidence
  records retain the remote node identity and source provenance. Added transport
  regression assertions for callback delivery and sequence ordering. Exact-head
  CI pending.

- 2026-12-23: Added a durable provider lifecycle operation ledger for local
  volume provision/deprovision and snapshot/backup operations. It enforces
  configurable active-volume and capacity quotas, binds idempotency keys to
  canonical requests, persists RUNNING/SUCCEEDED/FAILED state, prevents unsafe
  automatic replay after a crash, and exposes authenticated operation history
  and execution endpoints. External cloud adapter reconciliation and billing
  are still not claimed.

- 2026-12-23: Added shared SQLite OIDC transaction/session storage and HTTPS-only
  browser authorization start/callback/logout routes. Sessions are opaque,
  server-side, expiry-bounded and revocable; unsafe cookie-authenticated requests
  require a double-submit CSRF token bound to the server-side session. Access
  tokens are never placed in URLs or browser storage. Exact-head CI and live
  reverse-proxy/identity-provider acceptance remain pending.

- 2026-12-23: Added request-based SLO evaluation over integrity-checked `sli`
  evidence. The evaluator validates counters and time windows, computes
  availability and error-budget consumption, reports MET/BREACHED/NO_DATA, and
  remains ADVISORY_ONLY. Added authenticated API and CLI entry points plus
  regression tests for targets, windows, malformed counters and budget burn.

- 2026-12-23: Extended authenticated mTLS heartbeat ingestion to validate and
  persist per-service request SLI counters. SLO evaluation can now filter by
  service ID, with API/CLI and OpenAPI contracts updated. Invalid service IDs,
  counter shapes and counts are rejected before heartbeat acceptance.

- 2026-12-23: Added deterministic ordinary-least-squares capacity trend
  forecasting over recent memory, disk and CPU capacity evidence. It reports
  INSUFFICIENT_DATA rather than inventing a forecast when sample coverage is
  inadequate, and is exposed through authenticated API/CLI and OpenAPI. It is
  explicitly advisory and is not a predictive model trained on production data.
