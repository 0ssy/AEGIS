"""Authenticated rollback plan/execution HTTP operations.

Tenant scope is part of the path so authorization can resolve the resource
before any lookup. All reads and writes are filtered by that scope; a plan or
execution belonging to another scope is treated as not found. The durable plan
and execution stores remain authoritative; this module only transports
requests and maps failures to safe status codes.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional
import re

from control_plane.rollback_plan import (
    RollbackPlanError,
    create_rollback_plan,
    execute_rollback_plan,
    get_execution,
    get_plan,
    get_plan_details,
    list_executions,
    list_plans,
    reconcile_rollback_execution,
    decide_rollback_plan,
)
from control_plane.release_snapshot import create_release_snapshot


_ARTIFACT_RE = re.compile(r"sha256:[0-9a-f]{64}")


class RollbackAPIError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _object(body: Any) -> dict[str, Any]:
    if body is None:
        return {}
    if not isinstance(body, dict):
        raise RollbackAPIError(422, "request body must be a JSON object")
    return body


def _query(query: dict, key: str, default: Any) -> Any:
    values = query.get(key)
    if values is None:
        return default
    if isinstance(values, list):
        return values[0] if values else default
    return values


def _require_text(body: dict, key: str) -> str:
    value = body.get(key)
    if not isinstance(value, str) or not value.strip():
        raise RollbackAPIError(422, f"{key} is required")
    return value.strip()


def _require_generation(body: dict) -> int:
    value = body.get("target_generation")
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise RollbackAPIError(422, "target_generation must be a positive integer")
    return value


def _require_artifact(body: dict) -> str:
    value = body.get("artifact_id")
    if not isinstance(value, str) or not _ARTIFACT_RE.fullmatch(value):
        raise RollbackAPIError(422, "artifact_id must be a sha256 digest")
    return value


def _require_config(body: dict) -> dict:
    value = body.get("config")
    if not isinstance(value, dict):
        raise RollbackAPIError(422, "config must be an object")
    return value


def _audit(
    authorization_store: Any,
    principal_id: str,
    action: str,
    scope: str,
    allowed: bool,
    details: dict[str, Any],
) -> None:
    if authorization_store is None:
        return
    authorization_store.record_operation(
        principal_id,
        action,
        f"project/{scope}/rollback",
        "ALLOW" if allowed else "DENY",
        details,
    )


def _create_plan(
    *,
    scope: str,
    body: dict,
    artifact_registry: Any,
    authorization_store: Any,
    principal_id: str,
    clock: datetime,
) -> tuple[int, dict]:
    workload_id = _require_text(body, "workload_id")
    target_generation = _require_generation(body)
    target_node_id = _require_text(body, "target_node_id")
    artifact_id = _require_artifact(body)
    config = _require_config(body)
    reason = _require_text(body, "reason")

    if artifact_registry is not None and callable(
        getattr(artifact_registry, "get", None)
    ):
        try:
            artifact = artifact_registry.get(
                artifact_id, verify=True, missing_ok=False
            )
        except Exception as exc:
            raise RollbackAPIError(
                422, f"artifact is not available: {exc}"
            ) from exc
        if artifact is None:
            raise RollbackAPIError(422, "artifact is not available")

    snapshot = create_release_snapshot(
        scope=scope,
        workload_id=workload_id,
        artifact_id=artifact_id,
        config=config,
        target_generation=target_generation,
        created_at=clock,
        status="PINNED",
    )
    try:
        plan = create_rollback_plan(
            scope=scope,
            workload_id=workload_id,
            snapshot=snapshot,
            target_generation=target_generation,
            target_node_id=target_node_id,
            reason=reason,
            generated_by_principal_id=principal_id,
            generated_at=clock,
        )
    except RollbackPlanError as exc:
        raise RollbackAPIError(422, str(exc)) from exc
    _audit(
        authorization_store,
        principal_id,
        "rollback.plan",
        scope,
        True,
        {
            "plan_id": plan.plan_id,
            "workload_id": workload_id,
            "target_generation": target_generation,
            "target_node_id": target_node_id,
        },
    )
    return 201, {"plan": get_plan_details(plan.plan_id)}


def _execute_plan(
    *,
    scope: str,
    plan_id: str,
    body: dict,
    executor: Any,
    authorization_store: Any,
    principal_id: str,
) -> tuple[int, dict]:
    if body.get("confirm") is not True:
        raise RollbackAPIError(422, "execution requires confirm=true")
    try:
        plan = get_plan(plan_id)
    except RollbackPlanError as exc:
        raise RollbackAPIError(409, str(exc)) from exc
    if plan is None or plan.scope != scope:
        raise RollbackAPIError(404, "rollback plan not found")
    details = get_plan_details(plan_id)
    approval = details.get("approval") if details else None
    if approval is None or not approval.get("approved"):
        raise RollbackAPIError(409, "plan is not approved")
    if plan.execution_status != "NOT_EXECUTED":
        raise RollbackAPIError(409, "plan is not eligible for execution")
    if executor is None:
        raise RollbackAPIError(503, "rollback executor is not configured")
    try:
        result = execute_rollback_plan(
            plan_id,
            principal_id=principal_id,
            authorization_store=authorization_store,
            resource_scope=f"project/{scope}/*",
            executor=executor,
        )
    except RollbackPlanError as exc:
        raise RollbackAPIError(409, str(exc)) from exc
    details = get_plan_details(plan_id)
    execution = next(
        (
            item
            for item in (details or {}).get("executions", [])
            if item.get("execution_id") == result.get("execution_id")
        ),
        result,
    )
    _audit(
        authorization_store,
        principal_id,
        "rollback.execute",
        scope,
        True,
        {
            "plan_id": plan_id,
            "execution_id": result.get("execution_id"),
            "status": result.get("execution_status"),
        },
    )
    return 200, {"execution": execution, "plan": details}


def _reconcile_execution(
    *,
    scope: str,
    execution_id: str,
    body: dict,
    authorization_store: Any,
    principal_id: str,
) -> tuple[int, dict]:
    execution = get_execution(execution_id)
    if execution is None or execution.get("scope") != scope:
        raise RollbackAPIError(404, "rollback execution not found")
    if execution.get("status") not in ("EXECUTING", "INDETERMINATE"):
        raise RollbackAPIError(409, "execution is not eligible for reconciliation")
    outcome = body.get("outcome")
    if outcome not in ("SUCCESS", "FAILED", "INDETERMINATE"):
        raise RollbackAPIError(
            422, "outcome must be SUCCESS, FAILED, or INDETERMINATE"
        )
    detail = body.get("detail", "")
    if not isinstance(detail, str):
        raise RollbackAPIError(422, "detail must be a string")
    try:
        result = reconcile_rollback_execution(
            execution_id,
            principal_id=principal_id,
            authorization_store=authorization_store,
            resource_scope=f"project/{scope}/*",
            outcome=outcome,
            detail=detail,
        )
    except RollbackPlanError as exc:
        raise RollbackAPIError(409, str(exc)) from exc
    _audit(
        authorization_store,
        principal_id,
        "rollback.reconcile",
        scope,
        True,
        {
            "execution_id": execution_id,
            "plan_id": execution.get("plan_id"),
            "outcome": outcome,
        },
    )
    return 200, {"execution": result}


def handle_rollback_request(
    *,
    method: str,
    path: str,
    query: dict,
    body: Any,
    principal_id: str,
    authorization_store: Any,
    executor: Any,
    artifact_registry: Any,
    clock: Optional[datetime] = None,
) -> tuple[int, dict]:
    """Route a rollback request; returns (status, JSON payload)."""
    segments = [segment for segment in path.split("/") if segment]
    if len(segments) < 4 or segments[:3] != ["v1", "rollback", "projects"]:
        return 404, {"error": "not found"}
    scope = segments[3]
    rest = segments[4:]
    if not scope:
        return 404, {"error": "not found"}
    now = clock or datetime.now(timezone.utc)

    if rest == ["plans"] and method == "POST":
        return _create_plan(
            scope=scope,
            body=_object(body),
            artifact_registry=artifact_registry,
            authorization_store=authorization_store,
            principal_id=principal_id,
            clock=now,
        )
    if rest == ["plans"] and method == "GET":
        workload_id = _query(query, "workload_id", None)
        if workload_id is not None and (
            not isinstance(workload_id, str) or not workload_id.strip()
        ):
            raise RollbackAPIError(422, "workload_id must be a non-empty string")
        limit = _query(query, "limit", 50)
        try:
            limit = int(limit)
        except (TypeError, ValueError):
            raise RollbackAPIError(422, "limit must be an integer")
        plans = list_plans(
            scope=scope,
            workload_id=workload_id.strip() if isinstance(workload_id, str) else None,
            limit=limit,
        )
        return 200, {"plans": plans}

    if len(rest) == 2 and rest[0] == "plans" and method == "GET":
        details = get_plan_details(rest[1])
        if details is None or details.get("scope") != scope:
            return 404, {"error": "rollback plan not found"}
        return 200, details

    if (
        len(rest) == 3
        and rest[0] == "plans"
        and rest[2] == "approval"
        and method == "POST"
    ):
        plan = get_plan(rest[1])
        if plan is None or plan.scope != scope:
            return 404, {"error": "rollback plan not found"}
        body_obj = _object(body)
        decision = body_obj.get("decision")
        if decision not in ("approve", "reject"):
            raise RollbackAPIError(422, "decision must be approve or reject")
        detail = body_obj.get("detail", "")
        if not isinstance(detail, str):
            raise RollbackAPIError(422, "detail must be a string")
        try:
            approval = decide_rollback_plan(
                plan,
                principal_id,
                authorization_store,
                f"project/{scope}/*",
                decision,
                detail,
            )
        except (RollbackPlanError, ValueError) as exc:
            raise RollbackAPIError(409, str(exc)) from exc
        return 200, {
            "approval": approval,
            "plan": get_plan_details(plan.plan_id),
        }

    if (
        len(rest) == 3
        and rest[0] == "plans"
        and rest[2] == "execution"
        and method == "POST"
    ):
        return _execute_plan(
            scope=scope,
            plan_id=rest[1],
            body=_object(body),
            executor=executor,
            authorization_store=authorization_store,
            principal_id=principal_id,
        )

    if len(rest) == 3 and rest[0] == "plans" and rest[2] == "executions" and method == "GET":
        executions = list_executions(scope=scope, plan_id=rest[1])
        return 200, {"executions": executions}

    if len(rest) == 2 and rest[0] == "executions" and method == "GET":
        execution = get_execution(rest[1])
        if execution is None or execution.get("scope") != scope:
            return 404, {"error": "rollback execution not found"}
        return 200, {
            "execution": execution,
            "plan": get_plan_details(execution["plan_id"]),
        }

    if (
        len(rest) == 3
        and rest[0] == "executions"
        and rest[2] == "reconcile"
        and method == "POST"
    ):
        return _reconcile_execution(
            scope=scope,
            execution_id=rest[1],
            body=_object(body),
            authorization_store=authorization_store,
            principal_id=principal_id,
        )

    if len(rest) == 1 and rest[0] == "executions" and method == "GET":
        executions = list_executions(scope=scope)
        return 200, {"executions": executions}

    return 404, {"error": "not found"}