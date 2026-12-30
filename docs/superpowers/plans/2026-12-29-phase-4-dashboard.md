# Phase 4 — Dashboard and User Experience Implementation Plan

> **For agentic workers:** Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Enhance the AEGIS dashboard to provide infrastructure and service visibility, deployment and release history, remediation and approval visibility, rollback workflows, incident and operational evidence, clear resource states, error/loading/empty/recovery states, responsive layouts, and accessible keyboard navigation per `new.txt` Phase 4 acceptance criteria.

**Architecture:** Build on existing `dashboard/index.html` (HTML/CSS/JS single-page app) and `control_plane/http_api.py` (existing REST API). Add new API endpoints for rollback plan visibility and remediation plan visibility. Enhance the dashboard with new views, improved states, and accessibility improvements.

**Tech Stack:** HTML5, CSS3, vanilla JavaScript (no new dependencies per new.txt), existing AEGIS design tokens (sand/graphite/purple-violet).

**Spec:** `C:\Users\josep\Projects\AEGIS\new.txt` — Phase 4 section.

## Global Constraints
- Preserve existing application architecture and current functional views (Rule from new.txt Phase 4)
- Use sand/graphite/purple-violet visual identity (new.txt Phase 4)
- Use motion to communicate actual system state, not decoration (new.txt Phase 4)
- Respect prefers-reduced-motion (new.txt Phase 4)
- Use GSAP, Three.js or additional libraries only when justified (new.txt Phase 4 - prefer no new deps)
- Never weaken, delete, or bypass existing tests or security controls (Rule 2)
- Preserve backward compatibility (Rule 10)

## Review Focus
1. **Dashboard states accurately represent backend state** - loading, empty, error, success states must match actual API responses
2. **Keyboard navigation** - all interactive elements reachable via Tab, visible focus indicators
3. **Status announcements** - ARIA live regions for status changes
4. **Visual identity** - sand/graphite/purple-violet colors preserved
5. **Motion** - used for state communication, not decoration; respects prefers-reduced-motion
6. **Responsive layouts** - works on mobile and desktop

## Tasks

### Task 1: Add release/deployment history API endpoints
**Files:**
- Modify: `control_plane/http_api.py`
- Create: `tests/test_http_api_release_history.py`

**Interfaces:**
- Consumes: RolloutStore data
- Produces: GET `/v1/projects/{scope}/environments/{env}/services/{service}/deployments` → deployment history, GET `/v1/rollback-plans/{scope}` → rollback plans

- [ ] **Step 1: Write failing test for deployment history API**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement deployment history API endpoint**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Commit**

### Task 2: Add remediation/approval visibility API endpoints
**Files:**
- Modify: `control_plane/http_api.py`
- Create: `tests/test_http_api_remediation_visibility.py`

**Interfaces:**
- Consumes: remediation plan/approval data
- Produces: GET `/v1/remediation/plans` → remediation plans, GET `/v1/remediation/approvals` → approvals

- [ ] **Step 1: Write failing test for remediation visibility API**
- [ ] **Step 2: Run test to verify it fails**
- [ ] **Step 3: Implement remediation visibility API endpoints**
- [ ] **Step 4: Run test to verify it passes**
- [ ] **Step 5: Commit**

### Task 3: Add releases view to dashboard
**Files:**
- Modify: `dashboard/index.html`

**Interfaces:**
- Consumes: deployment history API
- Produces: UI showing release history with status, artifact, timestamps

- [ ] **Step 1: Write failing test for releases view (manual/visual)**
- [ ] **Step 2: Implement releases view in dashboard HTML/JS**
- [ ] **Step 3: Verify manually**
- [ ] **Step 4: Commit**

### Task 4: Add remediation/approvals view to dashboard
**Files:**
- Modify: `dashboard/index.html`

**Interfaces:**
- Consumes: remediation plans and approvals API
- Produces: UI showing remediation plans, approval status, approver

- [ ] **Step 1: Implement remediation/approvals view**
- [ ] **Step 2: Verify manually**
- [ ] **Step 3: Commit**

### Task 5: Improve loading, empty, error, recovery states
**Files:**
- Modify: `dashboard/index.html`

**Interfaces:**
- Consumes: existing API responses
- Produces: improved UI states with skeleton loading, empty states, error recovery

- [ ] **Step 1: Implement improved loading/empty/error states**
- [ ] **Step 2: Verify manually**
- [ ] **Step 3: Commit**

### Task 6: Accessibility improvements (keyboard navigation, ARIA, focus)
**Files:**
- Modify: `dashboard/index.html`

**Interfaces:**
- Consumes: existing HTML/JS
- Produces: improved keyboard navigation, ARIA labels, focus management, status announcements

- [ ] **Step 1: Implement accessibility improvements**
- [ ] **Step 2: Verify manually**
- [ ] **Step 3: Commit**

### Task 7: Visual identity refinement (sand/graphite/purple-violet)
**Files:**
- Modify: `dashboard/index.html`

**Interfaces:**
- Consumes: existing CSS
- Produces: refined color palette matching AEGIS visual identity

- [ ] **Step 1: Implement visual identity improvements**
- [ ] **Step 2: Verify manually**
- [ ] **Step 3: Commit**

### Task 8: Full Phase 4 regression suite
**Files:**
- Modify: none (test only)

- [ ] **Step 1: Run full test suite** (`python -m unittest discover -v`)
- [ ] **Step 2: Report exact exit codes, test counts, failures, errors, skips**
- [ ] **Step 3: Update documentation**
- [ ] **Step 4: Inspect git diff and verify unrelated changes intact**
- [ ] **Step 5: Commit**
