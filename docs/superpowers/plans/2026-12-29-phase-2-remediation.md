# Phase 2 — Remediation and Control-Plane Integration Implementation Plan

> **For agentic workers:** Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Establish a durable, authenticated, auditable human-approval boundary for infrastructure remediation per `new.txt` Phase 2 acceptance criteria.

**Architecture:** Integrate existing `control_plane/authorization.py` (RBAC + tamper-evident audit chain) with `remediation/` (plan generation, approval, execution). Add canonical plan hashing, tamper detection, authenticated principal identity, project-scoped authorization, self-approval prohibition, and legacy JSONL bypass prevention.

**Tech Stack:** Python 3, SQLite (existing `control_plane/authorization.py` pattern), hashlib/hmac for plan hashing, unittest for tests.

**Spec:** `C:\Users\josep\Projects\AEGIS\new.txt` — Phase 2 section.

## Global Constraints
- Never weaken, delete, or bypass existing tests or security controls (Rule 2)
- Never commit tokens, credentials, `.env` files, databases or sensitive runtime data (Rule 3)
- Preserve backward compatibility unless documented and approved (Rule 10)
- Maintain security-first defaults, explicit authorization boundaries and fail-closed behavior (Rule 13)
- Do not silently skip difficult acceptance criteria (Rule 14)
- Do not commit, merge or push automatically (Rule 6)

## Review Focus
1. **Plan tampering:** If `plan_hash` is modified after generation, `verify_plan_hash()` must return False
2. **Self-approval:** If `approver_principal_id == plan_generated_by_principal_id`, approval must be rejected
3. **Legacy JSONL bypass:** Remediation approvals that bypass control-plane `AuthorizationStore.require()` must be rejected
4. **Unauthorized/wrong-scope access:** A principal without `remediation.approve` on the target scope must not approve
5. **Duplicate/concurrent approvals:** A plan already approved must not be approved again
6. **Restart persistence:** After process restart, plan/approval/execution state must reconcile correctly
7. **Audit delivery failure:** If audit write fails, the remediation operation must fail closed

## Tasks

### Task 1: Canonical plan hashing and tamper detection
**Files:**
- Create: `tests/test_remediation_plan_hash.py`
- Modify: `remediation/remediation_engine.py`

**Interfaces:**
- Consumes: `generate_plan(incident, analysis)` — existing function
- Produces: `compute_plan_hash(plan)` → `str`, `verify_plan_hash(plan)` → `bool`

- [ ] **Step 1: Write failing test for plan hash computation**
```python
def test_plan_hash_is_deterministic():
    plan = generate_plan(incident, analysis)
    hash1 = compute_plan_hash(plan)
    hash2 = compute_plan_hash(plan)
    assert hash1 == hash2
    assert len(hash1) == 64  # SHA-256 hex

def test_plan_hash_changes_on_tampering():
    plan = generate_plan(incident, analysis)
    original_hash = compute_plan_hash(plan)
    plan["recommendations"][0]["action"] = "DELETE_SYSTEM_FILES"
    assert compute_plan_hash(plan) != original_hash

def test_verify_plan_hash_passes_for_untampered_plan():
    plan = generate_plan(incident, analysis)
    plan["plan_hash"] = compute_plan_hash(plan)
    assert verify_plan_hash(plan) is True

def test_verify_plan_hash_fails_for_tampered_plan():
    plan = generate_plan(incident, analysis)
    plan["plan_hash"] = compute_plan_hash(plan)
    plan["recommendations"][0]["action"] = "DELETE_SYSTEM_FILES"
    assert verify_plan_hash(plan) is False
```

- [ ] **Step 2: Run test to verify it fails** (compute_plan_hash not defined)
- [ ] **Step 3: Implement `compute_plan_hash` and `verify_plan_hash` in `remediation/remediation_engine.py`**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full remediation test suite**
- [ ] **Step 6: Commit**

### Task 2: Authenticated principal identity and project-scoped authorization for remediation
**Files:**
- Create: `tests/test_remediation_authorization.py`
- Modify: `remediation/approval_controller.py`, `remediation/execution_engine.py`

**Interfaces:**
- Consumes: `control_plane.authorization.AuthorizationStore.require(principal_id, permission, resource)`
- Produces: `require_remediation_approval(authorization_store, principal_id, plan_id)` → `AuthorizationDecision`, `require_remediation_execution(authorization_store, principal_id, plan_id)` → `AuthorizationDecision`

- [ ] **Step 1: Write failing tests for remediation authorization**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement authorization checks in approval_controller.py and execution_engine.py**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full remediation + authorization test suites**
- [ ] **Step 6: Commit**

### Task 3: Independent human approval; prohibit self-approval
**Files:**
- Modify: `remediation/approval_controller.py`
- Create: `tests/test_remediation_self_approval.py`

**Interfaces:**
- Consumes: `approval.record_approval(plan, approver_principal_id)`
- Produces: raises `ValueError` if `approver_principal_id == plan_generated_by_principal_id`

- [ ] **Step 1: Write failing tests for self-approval prohibition**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement self-approval check in record_approval**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full remediation test suite**
- [ ] **Step 6: Commit**

### Task 4: Audit-chain integration and durable audit delivery
**Files:**
- Modify: `remediation/execution_engine.py`, `remediation/approval_controller.py`
- Create: `tests/test_remediation_audit_chain.py`

**Interfaces:**
- Consumes: `control_plane.authorization.AuthorizationStore.record_operation()`
- Produces: audit records written to same chain as authorization decisions

- [ ] **Step 1: Write failing tests for audit-chain integration**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement audit-chain integration using AuthorizationStore.record_operation()**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full remediation + authorization test suites**
- [ ] **Step 6: Commit**

### Task 5: Prevention of legacy JSONL approval paths bypassing control-plane authorization
**Files:**
- Modify: `remediation/approval_controller.py`
- Create: `tests/test_remediation_bypass_prevention.py`

**Interfaces:**
- Consumes: `AuthorizationStore.require()`
- Produces: raises `AuthorizationError` if control-plane authorization is not satisfied

- [ ] **Step 1: Write failing tests for bypass prevention**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement control-plane authorization gating in approval_controller.py**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full remediation + authorization test suites**
- [ ] **Step 6: Commit**

### Task 6: Separation of approval from execution
**Files:**
- Create: `tests/test_remediation_separation.py`

**Interfaces:**
- Consumes: existing `approval_controller.record_approval()` and `execution_engine.execute_plan()`
- Produces: verified separation (execution without approval fails)

- [ ] **Step 1: Write failing tests for separation of concerns**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Verify existing implementation enforces separation**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full remediation test suite**
- [ ] **Step 6: Commit**

### Task 7: Persistent lifecycle records and safe restart behavior
**Files:**
- Modify: `remediation/execution_engine.py`
- Create: `tests/test_remediation_restart_recovery.py`

**Interfaces:**
- Consumes: existing `reconcile_execution_state()`
- Produces: verified restart recovery

- [ ] **Step 1: Write failing tests for restart recovery**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Verify existing reconcile_execution_state handles restart**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full remediation test suite**
- [ ] **Step 6: Commit**
