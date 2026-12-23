# F–H local acceptance lab and external release gates

This guide explains where the acceptance environment lives, how to run the
repeatable checks, and which results cannot honestly be inferred from a local
simulation. The lab is part of the AEGIS repository; it is not a second project.

## 1. Where the environment is created

| Environment | Repository location | Purpose |
| --- | --- | --- |
| Repeatable test harness | `tests/`, `.github/workflows/` | Unit, API, CLI, process, restart, concurrency and regression checks |
| Operator and host scripts | `scripts/` | Live Docker/Swarm, XFS, LUKS and recovery acceptance |
| Deployment assets | `deploy/` | systemd units, timers and service deployment definitions |
| Product contracts and runbooks | `docs/` | Installation, threat boundaries, recovery and acceptance evidence |
| Runtime implementation | `control_plane/`, `intelligence/`, `remediation/` | Product code exercised by the tests |

No cloud account is required for the first acceptance tier. Use the existing
Windows 11 development machine with Docker Desktop (Linux containers) for
local tests. The repository's separate-process tests run multiple node
processes on one host and exercise real local sockets and SQLite persistence.
They are useful integration evidence, but they are not a substitute for a
two-host network-partition test.

## 2. Local developer setup (Windows 11 / PowerShell)

From the directory where you keep your source repositories:

```powershell
git clone https://github.com/0ssy/AEGIS.git
cd AEGIS
git fetch origin pull/132/head:feature/fgh-integrated-foundations
git switch feature/fgh-integrated-foundations

python --version
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

If PowerShell blocks activation, run this for the current terminal only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

Run the complete regression suite:

```powershell
python -m compileall -q .
python -m unittest discover -v
```

Run focused F–H regression tests:

```powershell
python -m unittest discover -s tests -p "test_authorization.py" -v
python -m unittest discover -s tests -p "test_oidc.py" -v
python -m unittest discover -s tests -p "test_oidc_browser.py" -v
python -m unittest discover -s tests -p "test_provider_catalog.py" -v
python -m unittest discover -s tests -p "test_operations_intelligence.py" -v
python -m unittest discover -s tests -p "test_dependency_graph.py" -v
python -m unittest discover -s tests -p "test_remediation_engine.py" -v
python -m unittest discover -s tests -p "test_http_api.py" -v
python -m unittest discover -s tests -p "test_local_runtime.py" -v
```

Expected result: every command exits with code 0. Preserve the complete console
output and the exact Git commit SHA when recording an acceptance result. A
successful local run is not a substitute for the exact-head GitHub Actions run.

## 3. Docker and Linux host lab

Install Docker Desktop for Windows and enable its WSL 2 Linux engine. Confirm
that Docker is using Linux containers:

```powershell
docker version
docker info
docker run --rm hello-world
```

For Linux-only host acceptance scripts, use Ubuntu under WSL 2 or, preferably,
a dedicated Ubuntu host. From the repository root in that Linux environment:

```bash
for script in scripts/*.sh; do bash -n "$script"; done
```

The following scripts are deliberately destructive or require host
capabilities. Read each script and its corresponding runbook before running
with elevated privileges:

- `scripts/verify_networking_acceptance.sh` — requires two participating
  Docker Swarm nodes, separate Docker contexts, project workloads, egress
  proxy policy and a public HTTPS ingress route.
- `scripts/verify_xfs_project_quotas.sh` — requires a disposable XFS
  filesystem mounted with project quotas enabled and root privileges.
- `scripts/verify_luks_storage.py` — requires a disposable LUKS-backed
  test volume and recovery-key handling. Never experiment on the only copy
  of important data.
- `scripts/verify_offhost_recovery_set.py` — requires an operator-configured
  SFTP destination and strict SSH host-key pinning for the off-host drill.

Do not point these scripts at production data or a production cluster during
initial validation.

## 4. What can be accepted without purchasing infrastructure

The following can be tested on one development machine and in GitHub Actions:

- RBAC allow/deny behavior, project-scope boundaries, token hashing, expiry,
  revocation, audit append-only triggers, concurrent writers and full-chain
  verification.
- Evidence integrity, durable assessments, advisory-only authority and
  refusal to create an assessment without evidence.
- Provider descriptor validation, duplicate-ID protection, endpoint transport
  validation, capability filtering, conformance redaction and failure paths.
- API/CLI integration, process restart, local multi-process node transport,
  signed artifact handling, SQLite recovery and simulated partitions.
- Full Python compilation, shell syntax checks and the complete unit suite.

A simulator proves the software's response to the simulated condition. It
does not prove a provider's real API, hardware isolation, public ingress,
external identity service, kernel quota enforcement or off-host connectivity.

## 5. What needs real external resources

| Acceptance target | Minimum real environment | Evidence to retain |
| --- | --- | --- |
| F — OIDC / MFA / SSO | An OIDC identity provider and test users; a separate service identity | Login, token audience/issuer/expiry, MFA policy and cross-tenant denial test results |
| F — protected audit retention | A separately administered append-only/WORM destination and signing key | Export receipt, signature verification, retention policy and restore/tamper drill |
| F — security assessment | Independent reviewer and isolated test deployment | Threat model, penetration/fuzz results, findings and remediation evidence |
| G — fleet-wide intelligence | Two or more actual AEGIS nodes plus real storage/network/provider telemetry | Timestamped source evidence, dependency graph, causal test cases, forecast evaluation and false-positive report |
| G — bounded remediation | Disposable workload environment with independent approver identity | Approval record, scoped action, pre/post evidence, timeout and rollback proof |
| H — external providers | Provider sandbox accounts or self-hosted provider endpoints | Provision/deprovision lifecycle, idempotency, quota, reconciliation, isolation and failure tests |
| H — managed hosting | Dedicated hosts, public ingress/DNS, monitoring, backup target and incident-response operator | Tenant-isolation, restore, availability, billing attribution and incident exercises |

For a no-cost first real-node trial, use two spare x86-64 computers that can
run Ubuntu Server and Docker Engine. If spare machines are unavailable, use
two low-cost Linux VPS instances only when a budget is approved. A single
Windows laptop can run the local tests but cannot prove independent host
failure, separate power/network domains, or production-grade provider
isolation. Do not enter cloud credentials into the repository or CI logs.

## 6. Acceptance record format

For every live drill, create a dated record under a private operator evidence
directory (not a committed secrets or customer-data directory) containing:

1. Git commit SHA and AEGIS version.
2. Host OS/kernel, Docker Engine version, node IDs and provider adapter version.
3. Exact command and sanitized configuration (no credentials or private keys).
4. Start/end timestamps and complete stdout/stderr.
5. Expected versus observed result, including negative/failure cases.
6. Evidence hashes and the operator/reviewer sign-off.
7. Follow-up issue IDs for every failed assertion.

A gate is accepted only when its evidence is reproducible and reviewed. Never
convert an unrun host drill into a passing test by adding a mock or by changing
the status text.

## 7. Current workstream status

F, G and H remain **IN PROGRESS**. This guide makes the first acceptance
environment reproducible and separates local software evidence from external
operational evidence. It does not claim that the external gates have been run.


## Provider lifecycle acceptance

The local provider lifecycle is driven through the authenticated control-plane API.
Create a JSON request file, for example:

```json
{
  "operation": "provision_volume",
  "idempotency_key": "project-a-volume-web-001",
  "scope": "project-a",
  "resource_id": "web-data",
  "capacity_bytes": 1073741824
}
```

Execute and inspect the durable ledger:

```powershell
python -m control_plane.cli provider-operation local-NODE_ID provision-volume.json
python -m control_plane.cli provider-operations --scope project-a --state RUNNING
python -m control_plane.cli provider-operations --scope project-a --state SUCCEEDED
```

Replace `local-NODE_ID` with the registered local provider ID returned by
`provider-list`. Use a new idempotency key for each distinct operation; reusing
a key with a different request is rejected. Supported lifecycle operations are
`provision_volume`, `delete_volume`, `create_snapshot`, `delete_snapshot`,
`create_backup`, `delete_backup`, and `restore_backup`. A crash that leaves
an operation RUNNING is deliberately not replayed automatically; inspect the
provider and reconcile it manually before issuing a new operation key.


For an interrupted local volume operation, first inspect the ledger. Reconciliation
is allowed only for a provider adapter that can verify the actual resource state:

```powershell
python -m control_plane.cli provider-reconcile local-NODE_ID op-OPERATION_ID --scope project-a
```

The local adapter currently verifies volume creation/deletion against the durable
volume provider. Unsupported operation types remain UNKNOWN and require manual
inspection; they are never guessed or replayed.


## SLO telemetry acceptance

Remote node heartbeats may include a signed `health.sli` object keyed by
service ID, with exactly `good_events` and `total_events` integer counters.
For example:

```json
{
  "sli": {
    "checkout": {"good_events": 9990, "total_events": 10000}
  }
}
```

The control plane stores these counters as project-scoped, integrity-checked
SLI evidence with the reporting node and transport provenance. Evaluate the
project or one service:

```powershell
python -m control_plane.cli slo-evaluate project/project-a 0.999 3600 --service-id checkout
```

A result of `NO_DATA` is not considered healthy. SLO results are advisory and
do not trigger remediation.


## Capacity trend forecast acceptance

The forecast uses at least three timestamped capacity samples in the lookback
window and returns `INSUFFICIENT_DATA` when evidence coverage is inadequate.
It is a simple linear trend projection, not a trained model:

```powershell
python -m control_plane.cli capacity-forecast node/node-local 3600 --lookback-seconds 86400
```

Forecasts remain `ADVISORY_ONLY`; they do not trigger placement changes or
remediation.
