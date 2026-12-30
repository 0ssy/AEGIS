# Phase 3 — Release Management and Approval-Gated Rollback Implementation Plan

> **For agentic workers:** Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement safe, durable release history and human-approved rollback using the existing deployment and rollout infrastructure, per `new.txt` Phase 3 acceptance criteria.

**Architecture:** Build on existing `control_plane/rollouts.py` (RolloutStore, RolloutCoordinator), `control_plane/deployment.py` (DeploymentService), `control_plane/recovery_set.py` (build/read recovery sets). Add: release snapshots (pinned artifact + config + health), rollback plans with human approval boundary (reusing Phase 2 authorization pattern), release health observations, failure classification, artifact retention protection, and audit-event projection.

**Tech Stack:** Python 3, SQLite (existing patterns), hashlib/hmac for plan hashing, unittest for tests.

**Spec:** `C:\Users\josep\Projects\AEGIS\new.txt` — Phase 3 section.

## Global Constraints
- Never weaken, delete, or bypass existing tests or security controls (Rule 2)
- Never commit tokens, credentials, `.env` files, databases or sensitive runtime data (Rule 3)
- Preserve backward compatibility unless documented and approved (Rule 10)
- Maintain security-first defaults, explicit authorization boundaries and fail-closed behavior (Rule 13)
- Do not silently skip difficult acceptance criteria (Rule 14)
- Milestone-one scope must remain fail-closed: stateless services only, managed ingress required, OCI health-check readiness required, immutable artifact required, trusted online target node required, target must differ from active node, no unverified historical release backfill, no stateful rollback (Rule from new.txt Phase 3)

## Review Focus
1. **Release snapshot immutability:** Once pinned, artifact ID and config hash cannot change
2. **Rollback plan approval:** No rollback execution without human approval through control-plane authorization
3. **Approval-bound plan hashes:** Rollback plan hash must be verified before execution
4. **Monotonic generation restoration:** Target generation must differ from active node generation
5. **Artifact retention protection:** Pinned artifacts cannot be garbage collected
6. **Failure classification:** Failed rollouts must be marked recovery-required
7. **Restart persistence:** Rollback state must survive process restart
8. **Cross-project isolation:** Rollback plans scoped to project/workload

## Tasks

### Task 1: Release snapshot with pinned artifact and config provenance
**Files:**
- Create: `tests/test_release_snapshot.py`
- Modify: `control_plane/deployment.py` (or new `control_plane/release_snapshot.py`)

**Interfaces:**
- Consumes: `DeploymentRequest`, build artifact ID, config
- Produces: `create_release_snapshot()` → `ReleaseSnapshot`, `verify_snapshot_provenance()` → `bool`

- [ ] **Step 1: Write failing test for release snapshot creation and provenance verification**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement release snapshot creation and provenance verification**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full rollout/deployment test suite**
- [ ] **Step 6: Commit**

### Task 2: Release health observations
**Files:**
- Create: `tests/test_release_health.py`
- Modify: `control_plane/rollouts.py` (or new module)

**Interfaces:**
- Consumes: rollout record, health check result
- Produces: `record_release_health()` → health observation record, `verify_previously_healthy()` → `bool`

- [ ] **Step 1: Write failing test for release health observations**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement release health observation recording and verification**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full rollout test suite**
- [ ] **Step 6: Commit**

### Task 3: Durable rollback plans with human approval boundary
**Files:**
- Create: `tests/test_rollback_plan.py`
- Create: `control_plane/rollback_plan.py` (new module, following Phase 2 remediation pattern)
- Modify: `control_plane/authorization.py` (add `rollback.approve` permission)

**Interfaces:**
- Consumes: `AuthorizationStore.require(principal_id, "rollback.approve", scope)`
- Produces: `create_rollback_plan()`, `approve_rollback_plan()`, `execute_rollback_plan()` with approval gating

- [ ] **Step 1: Write failing test for rollback plan creation, approval, and execution**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement rollback plan module with approval boundary**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full rollout + authorization test suite**
- [ ] **Step 6: Commit**

### Task 4: Approval-bound plan hashes for rollback
**Files:**
- Modify: `control_plane/rollback_plan.py`
- Create: `tests/test_rollback_plan_hash.py`

**Interfaces:**
- Consumes: rollback plan dict
- Produces: `compute_rollback_plan_hash()`, `verify_rollback_plan_hash()`

- [ ] **Step 1: Write failing test for rollback plan hash**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement rollback plan hash computation and verification**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full rollback plan test suite**
- [ ] **Step 6: Commit**

### Task 5: Monotonic generation restoration and target-node validation
**Files:**
- Modify: `control_plane/rollback_plan.py`
- Create: `tests/test_rollback_generation_validation.py`

**Interfaces:**
- Consumes: rollback plan, current active generation/node
- Produces: validation that target generation differs from active, target node differs from active node

- [ ] **Step 1: Write failing test for generation and node validation**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement monotonic generation and target-node validation**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full rollback plan test suite**
- [ ] **Step 6: Commit**

### Task 6: Failure classification and recovery-required states
**Files:**
- Modify: `control_plane/rollouts.py`
- Create: `tests/test_rollback_failure_classification.py`

**Interfaces:**
- Consumes: rollout record with failure details
- Produces: `classify_failure()`, mark rollout as `recovery_required`

- [ ] **Step 1: Write failing test for failure classification**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement failure classification and recovery-required state**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full rollout test suite**
- [ ] **Step 6: Commit**

### Task 7: Artifact retention protection
**Files:**
- Create: `tests/test_artifact_retention.py`
- Modify: `control_plane/builds.py` (or deployment module)

**Interfaces:**
- Consumes: artifact ID, pin status
- Produces: `pin_artifact()`, `unpin_artifact()`, `is_artifact_pinned()`

- [ ] **Step 1: Write failing test for artifact retention protection**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement artifact pinning and retention protection**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full build/deployment test suite**
- [ ] **Step 6: Commit**

### Task 8: Audit events and deployment history projection
**Files:**
- Modify: `control_plane/rollouts.py`, `control_plane/deployment.py`
- Create: `tests/test_deployment_audit_projection.py`

**Interfaces:**
- Consumes: rollout/deployment events
- Produces: `project_deployment_history()` → ordered audit events

- [ ] **Step 1: Write failing test for deployment history projection**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement deployment history projection from audit events**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full rollout/deployment test suite**
- [ ] **Step 6: Commit**

### Task 9: Durable rollback operation state and restart recovery
**Files:**
- Modify: `control_plane/rollback_plan.py`
- Create: `tests/test_rollback_restart_recovery.py`

**Interfaces:**
- Consumes: rollback plan state, execution audit records
- Produces: `reconcile_rollback_state()` → recovered plan state

- [ ] **Step 1: Write failing test for rollback restart recovery**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement rollback state reconciliation**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full rollback plan test suite**
- [ ] **Step 6: Commit**

### Task 10: Full Phase 3 regression suite
**Files:**
- Modify: none (test only)

**Interfaces:**
- Consumes: all Phase 3 test modules
- Produces: full test suite execution

- [ ] **Step 1: Run full test suite** (`python -m unittest discover -v`)
- [ ] **Step 2: Report exact exit codes, test counts, failures, errors, skips**
- [ ] **Step 3: Update documentation**
- [ ] **Step 4: Inspect git diff and verify unrelated changes intact**
- [ ] **Step 5: Commit**
