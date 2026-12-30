# Phase 5 — Security and Operational Hardening Implementation Plan

> **For agentic workers:** Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Harden AEGIS security with secret rotation, audit export, device attestation, and supply-chain verification per `new.txt` Phase 5 acceptance criteria.

**Architecture:** Build on existing `control_plane/secrets.py` (Fernet encryption), `control_plane/pki.py` (CA), `control_plane/remote_agent_transport.py` (mTLS), `control_plane/authorization.py` (audit chain), `control_plane/builds.py` (SBOM).

**Tech Stack:** Python 3, cryptography library (Fernet, X.509), SQLite, unittest.

**Spec:** `C:\Users\josep\Projects\AEGIS\new.txt` — Phase 5 section.

## Global Constraints
- Never weaken, delete, or bypass existing tests or security controls (Rule 2)
- Never commit tokens, credentials, `.env` files, databases or sensitive runtime data (Rule 3)
- Preserve backward compatibility unless documented and approved (Rule 10)
- Maintain security-first defaults, explicit authorization boundaries and fail-closed behavior (Rule 13)
- Do not silently skip difficult acceptance criteria (Rule 14)

## Review Focus
1. **Secret rotation:** Old key versions must remain decryptable; new key becomes active
2. **Audit export:** Must produce tamper-evident, complete export
3. **Device attestation:** Must verify device identity against PKI
4. **SBOM verification:** Must verify artifact SBOM matches build record

## Tasks

### Task 1: Secret rotation for SQLiteSecretStore
**Files:**
- Create: `tests/test_secret_rotation.py`
- Modify: `control_plane/secrets.py`

**Interfaces:**
- Consumes: existing `SQLiteSecretStore`, `SecretMetadata`
- Produces: `rotate_encryption_key()` → new key ID, `decrypt_with_version()` → decrypt with specific key version

- [ ] **Step 1: Write failing test for secret key rotation**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement key rotation in SQLiteSecretStore**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full secrets test suite**
- [ ] **Step 6: Commit**

### Task 2: Audit export endpoint
**Files:**
- Modify: `control_plane/http_api.py`
- Create: `tests/test_http_api_audit_export.py`

**Interfaces:**
- Consumes: `AuthorizationStore.audit_events()`
- Produces: GET `/v1/audit/export` → tamper-evident audit export

- [ ] **Step 1: Write failing test for audit export API**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement audit export API endpoint**
- [ ] **Step 3: Run test to verify it passes**
- [ ] **Step 4: Run full http_api test suite**
- [ ] **Step 5: Commit**

### Task 3: Device attestation verification
**Files:**
- Modify: `control_plane/pki.py`
- Create: `tests/test_device_attestation.py`

**Interfaces:**
- Consumes: device certificate, CA trust anchor
- Produces: `verify_device_attestation()` → bool

- [ ] **Step 1: Write failing test for device attestation**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement device attestation verification**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full PKI test suite**
- [ ] **Step 6: Commit**

### Task 4: SBOM verification for builds
**Files:**
- Modify: `control_plane/builds.py`
- Create: `tests/test_sbom_verification.py`

**Interfaces:**
- Consumes: build record, SBOM document
- Produces: `verify_sbom()` → bool

- [ ] **Step 1: Write failing test for SBOM verification**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement SBOM verification**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Run full builds test suite**
- [ ] **Step 6: Commit**

### Task 5: Full Phase 5 regression suite
**Files:**
- Modify: none (test only)

- [ ] **Step 1: Run full test suite** (`python -m unittest discover -v`)
- [ ] **Step 2: Report exact exit codes, test counts, failures, errors, skips**
- [ ] **Step 3: Update documentation**
- [ ] **Step 4: Inspect git diff and verify unrelated changes intact**
- [ ] **Step 5: Commit**
