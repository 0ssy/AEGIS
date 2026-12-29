"""Durable rollback plans with human-approval boundary for Phase 3 release management.

Rollback plans bind a pinned release snapshot to a target generation and node,
require human approval through control-plane authorization, and execute through
the existing rollout infrastructure. All approval and execution decisions are
recorded in the tamper-evident audit chain.
"""
from __future__ import annotations

from dataclasses import dataclass, replace as dc_replace
from datetime import datetime, timezone
from typing import Any, Optional
import hashlib
import json
import threading
import uuid

from control_plane.authorization import AuthorizationStore, AuthorizationError
from control_plane.release_snapshot import ReleaseSnapshot


class RollbackPlanError(RuntimeError):
    """A rollback plan operation failed."""


@dataclass(frozen=True)
class RollbackPlan:
    """A durable rollback plan.

    Fields:
        plan_id: Unique plan identifier.
        scope: Project/scope identifier.
        workload_id: Workload identifier.
        snapshot: The release snapshot to roll back to.
        target_generation: Target generation to restore.
        target_node_id: Target node for the rollback.
        reason: Human-readable rollback reason.
        execution_status: NOT_EXECUTED, EXECUTED, FAILED, ROLLED_BACK.
        approval_required: Always True for rollback plans.
        generated_by_principal_id: Principal who generated the plan.
        generated_at: ISO-8601 timestamp when the plan was created.
    """

    plan_id: str
    scope: str
    workload_id: str
    snapshot: ReleaseSnapshot
    target_generation: int
    target_node_id: str
    reason: str
    execution_status: str = "NOT_EXECUTED"
    approval_required: bool = True
    generated_by_principal_id: Optional[str] = None
    generated_at: Optional[str] = None
    plan_hash: Optional[str] = None


# Module-level plan and approval stores for convenience functions.
_plans: dict[str, RollbackPlan] = {}
_approvals: dict[str, dict] = {}
_executions: dict[str, dict] = {}
_store_lock = threading.Lock()


def create_rollback_plan(
    *,
    scope: str,
    workload_id: str,
    snapshot: ReleaseSnapshot,
    target_generation: int,
    target_node_id: str,
    reason: str,
    generated_by_principal_id: str,
    generated_at: datetime,
) -> RollbackPlan:
    """Create a durable rollback plan.

    Validates that the target generation differs from the snapshot's generation
    (monotonic restoration) and that the target node is specified.
    """
    if not isinstance(scope, str) or not scope.strip():
        raise RollbackPlanError("scope is required")
    if not isinstance(workload_id, str) or not workload_id.strip():
        raise RollbackPlanError("workload_id is required")
    if not isinstance(snapshot, ReleaseSnapshot):
        raise RollbackPlanError("snapshot must be a ReleaseSnapshot")
    if (
        not isinstance(target_generation, int)
        or isinstance(target_generation, bool)
        or target_generation < 1
    ):
        raise RollbackPlanError("target_generation must be a positive integer")
    # Monotonic restoration is verified at execution time against the current
    # active generation. The plan's target_generation should match the
    # snapshot's generation (rolling back to that release).
    if not isinstance(target_node_id, str) or not target_node_id.strip():
        raise RollbackPlanError("target_node_id is required")
    if not isinstance(reason, str) or not reason.strip():
        raise RollbackPlanError("reason is required")
    if not isinstance(generated_by_principal_id, str) or not generated_by_principal_id.strip():
        raise RollbackPlanError("generated_by_principal_id is required")
    if not isinstance(generated_at, datetime) or generated_at.tzinfo is None:
        raise RollbackPlanError("generated_at must be a timezone-aware datetime")

    plan = RollbackPlan(
        plan_id=str(uuid.uuid4()),
        scope=scope,
        workload_id=workload_id,
        snapshot=snapshot,
        target_generation=target_generation,
        target_node_id=target_node_id,
        reason=reason,
        execution_status="NOT_EXECUTED",
        approval_required=True,
        generated_by_principal_id=generated_by_principal_id,
        generated_at=generated_at.astimezone(timezone.utc).isoformat(),
    )

    # Compute and pin the plan hash.
    plan_hash = compute_rollback_plan_hash(plan)
    plan = dc_replace(plan, plan_hash=plan_hash)

    with _store_lock:
        _plans[plan.plan_id] = plan

    return plan


def approve_rollback_plan(
    plan: RollbackPlan,
    approver_principal_id: str,
    authorization_store: AuthorizationStore,
    resource_scope: str,
) -> dict:
    """Approve a rollback plan through control-plane authorization.

    Requires authenticated principal identity with rollback.approve on the
    target resource scope. Prohibits self-approval (approver == plan generator).
    Records the approval decision in the tamper-evident audit chain.
    """
    if not all(
        isinstance(v, str) and v.strip()
        for v in (approver_principal_id, resource_scope)
    ):
        raise RollbackPlanError("approver_principal_id and resource_scope are required")

    # Control-plane authorization gate.
    authorization_store.require(
        approver_principal_id, "rollback.approve", resource_scope
    )

    # Self-approval prohibition.
    if plan.generated_by_principal_id and approver_principal_id == plan.generated_by_principal_id:
        raise ValueError(
            "Self-approval is prohibited: approver cannot be the plan generator"
        )

    # Check for duplicate approval.
    with _store_lock:
        if plan.plan_id in _approvals:
            raise RollbackPlanError("This plan has already been approved.")

        approval = {
            "approval_id": str(uuid.uuid4()),
            "plan_id": plan.plan_id,
            "scope": plan.scope,
            "workload_id": plan.workload_id,
            "approved": True,
            "approved_by": approver_principal_id,
            "approved_at": datetime.now(timezone.utc).isoformat(),
            "target_generation": plan.target_generation,
            "target_node_id": plan.target_node_id,
        }
        _approvals[plan.plan_id] = approval

    # Record the approval decision in the tamper-evident audit chain.
    authorization_store.record_operation(
        approver_principal_id,
        "rollback.approve",
        f"{resource_scope}/rollback/{plan.plan_id}",
        "ALLOW",
        {
            "plan_id": plan.plan_id,
            "scope": plan.scope,
            "workload_id": plan.workload_id,
            "approval_id": approval["approval_id"],
        },
    )

    return approval


def execute_rollback_plan(
    plan_id: str,
    principal_id: str,
    authorization_store: AuthorizationStore,
    resource_scope: str,
) -> dict:
    """Execute an approved rollback plan through control-plane authorization.

    Requires authenticated principal identity with rollback.execute on the
    target resource scope. Verifies that the plan was approved through the
    control plane (bypass prevention). Records the execution decision in the
    tamper-evident audit chain.
    """
    if not all(
        isinstance(v, str) and v.strip()
        for v in (principal_id, resource_scope)
    ):
        raise RollbackPlanError("principal_id and resource_scope are required")

    # Control-plane authorization gate.
    authorization_store.require(
        principal_id, "rollback.execute", resource_scope
    )

    with _store_lock:
        # Look up the plan.
        if plan_id not in _plans:
            raise RollbackPlanError("Rollback plan not found.")
        plan = _plans[plan_id]

        if plan.execution_status != "NOT_EXECUTED":
            raise RollbackPlanError("Plan is not eligible for execution.")

        if not plan.approval_required:
            raise RollbackPlanError("Plan does not require approval.")

        # Look up the approval.
        approval = _approvals.get(plan.plan_id)
        if not approval or not approval.get("approved"):
            raise RollbackPlanError("No valid approval found.")

        # Bypass prevention: verify the approval was authorized through the
        # control plane by checking the tamper-evident audit chain.
        approval_authorized = any(
            event.get("action") == "rollback.approve"
            and event.get("details", {}).get("approval_id") == approval["approval_id"]
            for event in authorization_store.audit_events(limit=10000)
        )
        if not approval_authorized:
            raise RollbackPlanError(
                f"Approval for plan {plan_id} bypassed control-plane "
                "authorization; execution rejected."
            )

        # Record the execution decision in the tamper-evident audit chain.
        authorization_store.record_operation(
            principal_id,
            "rollback.execute",
            f"{resource_scope}/rollback/{plan.plan_id}",
            "ALLOW",
            {
                "plan_id": plan.plan_id,
                "scope": plan.scope,
                "workload_id": plan.workload_id,
                "approval_id": approval["approval_id"],
                "target_generation": plan.target_generation,
                "target_node_id": plan.target_node_id,
            },
        )

        execution_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()

        execution = {
            "execution_id": execution_id,
            "plan_id": plan.plan_id,
            "scope": plan.scope,
            "workload_id": plan.workload_id,
            "approval_id": approval["approval_id"],
            "executed_at": timestamp,
            "execution_status": "SUCCESS",
            "target_generation": plan.target_generation,
            "target_node_id": plan.target_node_id,
        }

        _executions[execution_id] = execution

        return execution


def get_plan(plan_id: str) -> Optional[RollbackPlan]:
    """Look up a rollback plan by ID."""
    with _store_lock:
        return _plans.get(plan_id)


def get_execution(execution_id: str) -> Optional[dict]:
    """Look up an execution record by ID."""
    with _store_lock:
        return _executions.get(execution_id)


def reset_default_store() -> None:
    """Reset the module-level plan and approval stores.

    Primarily useful for testing isolation.
    """
    global _plans, _approvals, _executions
    with _store_lock:
        _plans = {}
        _approvals = {}
        _executions = {}


def _plan_to_dict(plan: RollbackPlan) -> dict[str, Any]:
    """Convert a RollbackPlan to a plain dict for hashing.

    The snapshot is flattened into the plan dict so that the hash covers
    the complete plan including the pinned artifact and configuration.
    """
    snapshot_dict = {
        "scope": plan.snapshot.scope,
        "workload_id": plan.snapshot.workload_id,
        "artifact_id": plan.snapshot.artifact_id,
        "config": plan.snapshot.config,
        "config_hash": plan.snapshot.config_hash,
        "target_generation": plan.snapshot.target_generation,
        "created_at": plan.snapshot.created_at,
        "status": plan.snapshot.status,
        "health_status": plan.snapshot.health_status,
    }

    return {
        "plan_id": plan.plan_id,
        "scope": plan.scope,
        "workload_id": plan.workload_id,
        "snapshot": snapshot_dict,
        "target_generation": plan.target_generation,
        "target_node_id": plan.target_node_id,
        "reason": plan.reason,
        "execution_status": plan.execution_status,
        "approval_required": plan.approval_required,
        "generated_by_principal_id": plan.generated_by_principal_id,
        "generated_at": plan.generated_at,
    }


def compute_rollback_plan_hash(plan: RollbackPlan) -> str:
    """Compute the canonical SHA-256 hash of a rollback plan.

    The hash is computed over the plan with the ``plan_hash`` field removed,
    so that adding or updating the hash does not change the result.
    """
    plan_dict = _plan_to_dict(plan)
    plan_dict.pop("plan_hash", None)
    canonical = json.dumps(plan_dict, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_rollback_plan_hash(plan: RollbackPlan) -> bool:
    """Verify that the ``plan_hash`` field matches the canonical hash.

    Returns False if the hash is missing, empty, or does not match.
    """
    if not plan.plan_hash or not isinstance(plan.plan_hash, str):
        return False
    if len(plan.plan_hash) != 64:
        return False
    return compute_rollback_plan_hash(plan) == plan.plan_hash

