# Workstream E implementation and acceptance matrix

This matrix records the current local implementation evidence. `Partial` means
some listed behavior exists; it is not a workstream completion claim.

| Requirement | Existing implementation | Missing implementation | Required changes | Tests required | Acceptance evidence |
|---|---|---|---|---|---|
| Projects, applications, environments, ownership and isolation | SQLite project/environment/service catalogue and API; service definitions are scoped by project | Application is represented as a service; tenant ownership still relies on incomplete identity scope | Finish tenant-aware storage/API authorization and lifecycle/status model | Cross-project and cross-tenant API/storage tests, restart tests | An unauthorized principal cannot read or mutate another tenant's records |
| Git sources and immutable revisions | Local Git source preparation requires full commit SHA; deployment record includes revision | Remote repository credential broker, webhooks, branch resolution UI and change comparison | Add safe credential reference flow and source/revision operations through API/CLI/SDK | Local repository branches, invalid commits, auth failure and revision traceability | Build and deployment both name the exact resolved commit |
| Build workers | Persistent build records and leased local worker claims, retry/recovery limits; authenticated scoped `POST/GET /v1/builds`, CLI and SDK build records | Worker registration, authenticated remote job protocol, logs/cancel/health and independent process execution | Add worker identity/capability registry, authenticated lease claim/report protocol and cancellation | Multi-process claim fencing, timeout, retry, duplicate report and worker loss | Current API executes through the configured local builder; independent remote worker execution is not implemented |
| Artifact registry | Content-addressed immutable local archives; project-scoped immutable tags; digest verification; retention pruning preserves tagged artifacts; service definitions can pin an artifact | Retention scheduling and cleanup of cross-system references | Add scheduled policy, deployment-history aware retention | Corruption, retention, duplicate tags, unauthorized access and promotion tests | Promoted service deploys the same registry digest without invoking a build; tagged artifacts survive pruning |
| Provenance and SBOM | Build pipeline generates CycloneDX or SPDX from supported manifests; binds SBOM and provenance to immutable artifact; configurable admission, enabled in local runtime | Broader ecosystem lockfile coverage, remote worker attestation and cryptographic publisher signatures | Expand manifest parsers and bind signed remote worker results | Invalid schema, tampering, mismatched artifact, admission denial, restart and deployment flow | Local deployment is rejected unless registry digest, provenance and attached SBOM verify |
| Deploy, promote, rollback and health | Deployment service, history, configured readiness, progressive rollout; pinned artifact is verified and reused across environment promotion | Rollback endpoint and post-deploy health verification/status in deployment history | Add verified rollback selection and actual-state readiness reconciliation | Interrupted rollout, unhealthy candidate, rollback authorization and same digest | Deployment failure is visible and rollback restores a previously verified artifact |
| API, CLI, SDK and dashboard | Authenticated API, OpenAPI contract, CLI, Python SDK, local dashboard; build/SBOM/provenance and pinned artifact operations are available via API/CLI/SDK | Dashboard build/SBOM/artifact/promotion/rollback and health controls; rollback API | Add dashboard controls over the existing scoped API and implement rollback | Contract parity and API/CLI/SDK/dashboard integration tests | One workflow is observable consistently through all surfaces |

## Implemented in this increment

- Registry SBOMs are stored durably in SQLite and bound by foreign key to an
  existing immutable artifact.
- CycloneDX and SPDX JSON documents receive structural validation and a
  canonical SHA-256 digest. One artifact's SBOM cannot be replaced with a
  different document; reads recompute the digest.
- Authenticated API `PUT`/`GET /v1/artifacts/{artifact_id}/sbom`, CLI
  `artifact-sbom-put` / `artifact-sbom`, and Python SDK `put_sbom()` / `sbom()`
  use the same registry record.
- Authenticated `POST/GET /v1/builds` records execute via the configured local
  build service. Project scope is enforced for build access, and API responses
  omit host context paths. CLI `build`, `build-list`, `build-get` and SDK
  `build()`, `builds()`, `build_record()` use these routes.
- Artifact listing requires a project scope when scoped RBAC is enabled and
  filters registry records by that scope. Individual artifact and SBOM routes
  resolve the artifact owner before authorization.
- API, CLI and SDK support immutable project tags and explicit retention prune
  requests. Pruning only targets artifacts beyond the retained newest count and
  minimum age; tagged artifacts are preserved. Dashboard exposes build, SBOM /
  provenance inspection, tag creation/listing, and retention operations.
- Build execution generates an artifact-bound CycloneDX 1.6 or SPDX 2.3
  document from `requirements.txt`, `pyproject.toml`, and/or `package-lock.json`
  manifests found in the guarded local build context. It reports recognized
  manifests in SBOM metadata. This inventory does not inspect opaque OS layers,
  dynamically downloaded dependencies, or every ecosystem lockfile.
- The local runtime enables `require_sbom` admission. The API records allow/deny
  evidence in the tamper-evident authorization audit chain and deploys the same
  prebuilt artifact only after registry archive, provenance, SBOM digest, and
  project association checks pass. Directly constructed APIs default to the
  `disabled` policy for backward compatibility; operators can configure
  `require_sbom` explicitly.
- Service definitions can pin `artifact_id`. Deployment verifies the registry
  digest, project ownership and provenance, checks SBOM admission when enabled,
  and hands the exact existing artifact record to DeploymentService. Promotion
  copies the pin and does not invoke the builder again. Rollback and verified
  health-state history remain open.

## Focused acceptance commands

```powershell
python -m unittest tests.test_artifact_registry tests.test_developer_platform tests.test_developer_sdk tests.test_cli -v
python -m json.tool api/openapi.json
```
