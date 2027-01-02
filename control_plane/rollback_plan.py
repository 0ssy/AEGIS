"""Durable rollback plans with a human-approval boundary.

Rollback plans bind a pinned release snapshot to a target generation and node,
require human approval through control-plane authorization, and are executed
through an explicit caller-supplied executor. Plans, approvals, and execution
claims/executions are stored in SQLite. Approval and execution decisions are
recorded in the tamper-evident audit chain.

The executor is responsible for the actual rollout/rollback side effects. This
module never fabricates a successful rollout: it persists an execution claim,
invokes the executor once, and only records SUCCESS after the executor reports
success. Executor failures that may have external side effects are recorded as
INDETERMINATE and require reconciliation; they are never automatically retried.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, replace as dc_replace
from datetime import datetime, timezone
from typing import Any, Callable, Optional
import hashlib
import json
import os
import re
import sqlite3
import tempfile
import threading
import uuid

from control_plane.authorization import AuthorizationStore, AuthorizationError
from control_plane.release_snapshot import ReleaseSnapshot


_SCHEMA_VERSION = 1
_MISSING = object()
_default_store_path: Optional[str] = None
_store_path: Optional[str] = None
_config_lock = threading.RLock()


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
        execution_status: NOT_EXECUTED, EXECUTING, EXECUTED, FAILED,
            INDETERMINATE, or ROLLED_BACK.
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


RollbackExecutor = Callable[[RollbackPlan, dict, dict], dict]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _default_database_path() -> str:
    global _default_store_path
    env_path = os.environ.get("AEGIS_ROLLBACK_PLANS_DB")
    if env_path:
        return os.path.abspath(os.path.expanduser(env_path))
    with _config_lock:
        if _default_store_path is None:
            descriptor, path = tempfile.mkstemp(
                prefix="aegis-rollback-plans-", suffix=".sqlite"
            )
            os.close(descriptor)
            _default_store_path = os.path.abspath(path)
        return _default_store_path


def _get_store_path() -> str:
    global _store_path
    with _config_lock:
        if _store_path is None:
            _store_path = _default_database_path()
        return _store_path


def _connect(path: str) -> sqlite3.Connection:
    connection = sqlite3.connect(path, timeout=5.0, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("PRAGMA busy_timeout=5000")
    connection.execute("PRAGMA synchronous=FULL")
    return connection


@contextmanager
def _transaction(connection: sqlite3.Connection):
    connection.execute("BEGIN IMMEDIATE")
    try:
        yield
        connection.execute("COMMIT")
    except BaseException:
        try:
            connection.execute("ROLLBACK")
        except sqlite3.OperationalError:
            pass
        raise


_PLAN_COLUMNS = {
    "plan_id",
    "scope",
    "workload_id",
    "snapshot_json",
    "target_generation",
    "target_node_id",
    "reason",
    "execution_status",
    "approval_required",
    "generated_by_principal_id",
    "generated_at",
    "plan_hash",
    "created_at",
    "updated_at",
}
_APPROVAL_COLUMNS = {
    "approval_id",
    "plan_id",
    "scope",
    "workload_id",
    "approved",
    "approved_by",
    "approved_at",
    "target_generation",
    "target_node_id",
}
_EXECUTION_COLUMNS = {
    "execution_id",
    "plan_id",
    "approval_id",
    "scope",
    "workload_id",
    "target_generation",
    "target_node_id",
    "status",
    "started_at",
    "finished_at",
    "error",
    "detail",
    "reconcile_required",
}


def _ensure_indexes(connection: sqlite3.Connection) -> None:
    """Ensure the v1 migration marker and supporting indexes exist.

    Indexes are non-destructive; the migration marker makes the applied schema
    version auditable without changing the schema version asserted by existing
    compatibility tests.
    """
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS rollback_schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL
        )
        """
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_rollback_plans_scope "
        "ON rollback_plans(scope, created_at DESC)"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_rollback_plans_workload "
        "ON rollback_plans(scope, workload_id, created_at DESC)"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_rollback_executions_plan "
        "ON rollback_executions(plan_id, started_at DESC)"
    )
    connection.execute(
        "INSERT OR IGNORE INTO rollback_schema_migrations(version, applied_at) "
        "VALUES(?, ?)",
        (_SCHEMA_VERSION, _now()),
    )


def _ensure_schema(connection: sqlite3.Connection) -> None:
    version = connection.execute("PRAGMA user_version").fetchone()[0]
    if version > _SCHEMA_VERSION:
        raise RollbackPlanError(
            f"Unsupported rollback schema version {version}; expected <= {_SCHEMA_VERSION}"
        )

    if version < _SCHEMA_VERSION:
        existing_tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        required_tables = {
            "rollback_plans": _PLAN_COLUMNS,
            "rollback_approvals": _APPROVAL_COLUMNS,
            "rollback_executions": _EXECUTION_COLUMNS,
        }
        for table, required_columns in required_tables.items():
            if table not in existing_tables:
                continue
            actual_columns = {
                row["name"]
                for row in connection.execute(f"PRAGMA table_info({table})")
            }
            missing = required_columns - actual_columns
            if missing:
                raise RollbackPlanError(
                    f"Rollback schema table {table} is missing columns "
                    f"{sorted(missing)}; refusing to modify existing data."
                )

        connection.execute("BEGIN IMMEDIATE")
        try:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS rollback_plans (
                    plan_id TEXT PRIMARY KEY,
                    scope TEXT NOT NULL,
                    workload_id TEXT NOT NULL,
                    snapshot_json TEXT NOT NULL,
                    target_generation INTEGER NOT NULL,
                    target_node_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    execution_status TEXT NOT NULL
                        CHECK (execution_status IN (
                            'NOT_EXECUTED', 'EXECUTING', 'EXECUTED',
                            'FAILED', 'INDETERMINATE', 'ROLLED_BACK'
                        )),
                    approval_required INTEGER NOT NULL,
                    generated_by_principal_id TEXT NOT NULL,
                    generated_at TEXT NOT NULL,
                    plan_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS rollback_approvals (
                    approval_id TEXT PRIMARY KEY,
                    plan_id TEXT NOT NULL UNIQUE,
                    scope TEXT NOT NULL,
                    workload_id TEXT NOT NULL,
                    approved INTEGER NOT NULL,
                    approved_by TEXT NOT NULL,
                    approved_at TEXT NOT NULL,
                    target_generation INTEGER NOT NULL,
                    target_node_id TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS rollback_executions (
                    execution_id TEXT PRIMARY KEY,
                    plan_id TEXT NOT NULL UNIQUE,
                    approval_id TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    workload_id TEXT NOT NULL,
                    target_generation INTEGER NOT NULL,
                    target_node_id TEXT NOT NULL,
                    status TEXT NOT NULL
                        CHECK (status IN ('EXECUTING', 'SUCCESS', 'FAILED', 'INDETERMINATE')),
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    error TEXT,
                    detail TEXT,
                    reconcile_required INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            _ensure_indexes(connection)
            connection.execute(f"PRAGMA user_version={_SCHEMA_VERSION}")
            connection.execute("COMMIT")
        except BaseException:
            try:
                connection.execute("ROLLBACK")
            except sqlite3.OperationalError:
                pass
            raise
    else:
        _ensure_indexes(connection)

    _validate_schema(connection)


def _validate_schema(connection: sqlite3.Connection) -> None:
    required_tables = {
        "rollback_plans": _PLAN_COLUMNS,
        "rollback_approvals": _APPROVAL_COLUMNS,
        "rollback_executions": _EXECUTION_COLUMNS,
    }
    for table, required_columns in required_tables.items():
        actual_columns = {
            row["name"]
            for row in connection.execute(f"PRAGMA table_info({table})")
        }
        missing = required_columns - actual_columns
        if missing:
            raise RollbackPlanError(
                f"Rollback schema table {table} is missing columns "
                f"{sorted(missing)}; refusing to modify existing data."
            )


def _plan_to_dict(plan: RollbackPlan) -> dict[str, Any]:
    """Return the immutable plan fields used for the pinned plan hash.

    Mutable execution state is deliberately excluded so a plan can transition
    from NOT_EXECUTED to EXECUTED/FAILED/INDETERMINATE without invalidating
    its plan hash.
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
        "approval_required": plan.approval_required,
        "generated_by_principal_id": plan.generated_by_principal_id,
        "generated_at": plan.generated_at,
    }


def _snapshot_from_dict(value: dict[str, Any]) -> ReleaseSnapshot:
    try:
        return ReleaseSnapshot(
            scope=value["scope"],
            workload_id=value["workload_id"],
            artifact_id=value["artifact_id"],
            config=value["config"],
            config_hash=value["config_hash"],
            target_generation=value["target_generation"],
            created_at=value["created_at"],
            status=value["status"],
            health_status=value["health_status"],
        )
    except KeyError as exc:
        raise RollbackPlanError(f"Invalid rollback plan snapshot: missing {exc}") from exc
    except TypeError as exc:
        raise RollbackPlanError("Invalid rollback plan snapshot.") from exc


def _row_to_plan(row: sqlite3.Row) -> RollbackPlan:
    try:
        snapshot = _snapshot_from_dict(json.loads(row["snapshot_json"]))
    except (TypeError, json.JSONDecodeError) as exc:
        raise RollbackPlanError("Rollback plan snapshot is not valid JSON.") from exc
    plan = RollbackPlan(
        plan_id=row["plan_id"],
        scope=row["scope"],
        workload_id=row["workload_id"],
        snapshot=snapshot,
        target_generation=row["target_generation"],
        target_node_id=row["target_node_id"],
        reason=row["reason"],
        execution_status=row["execution_status"],
        approval_required=bool(row["approval_required"]),
        generated_by_principal_id=row["generated_by_principal_id"],
        generated_at=row["generated_at"],
        plan_hash=row["plan_hash"],
    )
    if not verify_rollback_plan_hash(plan):
        raise RollbackPlanError("Rollback plan hash verification failed.")
    return plan


def _approval_from_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "approval_id": row["approval_id"],
        "plan_id": row["plan_id"],
        "scope": row["scope"],
        "workload_id": row["workload_id"],
        "approved": bool(row["approved"]),
        "approved_by": row["approved_by"],
        "approved_at": row["approved_at"],
        "target_generation": row["target_generation"],
        "target_node_id": row["target_node_id"],
    }


def _execution_from_row(row: sqlite3.Row) -> dict[str, Any]:
    reconcile_required = bool(row["reconcile_required"]) or row["status"] == "EXECUTING"
    return {
        "execution_id": row["execution_id"],
        "plan_id": row["plan_id"],
        "approval_id": row["approval_id"],
        "scope": row["scope"],
        "workload_id": row["workload_id"],
        "executed_at": row["started_at"],
        "execution_status": row["status"],
        "target_generation": row["target_generation"],
        "target_node_id": row["target_node_id"],
        "status": row["status"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"] or "",
        "error": row["error"] or "",
        "detail": row["detail"] or "",
        "reconcile_required": reconcile_required,
    }


def _get_plan_row(
    connection: sqlite3.Connection, plan_id: str
) -> Optional[sqlite3.Row]:
    return connection.execute(
        "SELECT * FROM rollback_plans WHERE plan_id=?", (plan_id,)
    ).fetchone()


def _get_approval_row(
    connection: sqlite3.Connection, plan_id: str
) -> Optional[sqlite3.Row]:
    return connection.execute(
        "SELECT * FROM rollback_approvals WHERE plan_id=?", (plan_id,)
    ).fetchone()


def _get_execution_row_by_plan(
    connection: sqlite3.Connection, plan_id: str
) -> Optional[sqlite3.Row]:
    return connection.execute(
        "SELECT * FROM rollback_executions WHERE plan_id=?", (plan_id,)
    ).fetchone()


def _get_execution_row_by_id(
    connection: sqlite3.Connection, execution_id: str
) -> Optional[sqlite3.Row]:
    return connection.execute(
        "SELECT * FROM rollback_executions WHERE execution_id=?", (execution_id,)
    ).fetchone()


def _finalize_execution(
    connection: sqlite3.Connection,
    *,
    execution_id: str,
    plan_id: str,
    execution_status: str,
    error: Optional[str] = None,
    detail: Optional[str] = None,
    reconcile_required: bool = False,
) -> None:
    plan_status = {
        "SUCCESS": "EXECUTED",
        "FAILED": "FAILED",
        "INDETERMINATE": "INDETERMINATE",
    }[execution_status]
    finished_at = _now()
    with _transaction(connection):
        execution = _get_execution_row_by_id(connection, execution_id)
        plan = _get_plan_row(connection, plan_id)
        if execution is None:
            raise RollbackPlanError("Execution record not found.")
        if plan is None:
            raise RollbackPlanError("Rollback plan not found.")
        if execution["plan_id"] != plan_id:
            raise RollbackPlanError("Execution does not belong to the rollback plan.")
        if execution["status"] != "EXECUTING" or plan["execution_status"] != "EXECUTING":
            raise RollbackPlanError("Execution is no longer active; reconciliation required.")
        cursor = connection.execute(
            """
            UPDATE rollback_executions
               SET status=?, finished_at=?, error=?, detail=?, reconcile_required=?
             WHERE execution_id=? AND status='EXECUTING'
            """,
            (
                execution_status,
                finished_at,
                error,
                detail,
                1 if reconcile_required else 0,
                execution_id,
            ),
        )
        if cursor.rowcount != 1:
            raise RollbackPlanError("Execution state changed concurrently.")
        cursor = connection.execute(
            """
            UPDATE rollback_plans
               SET execution_status=?, updated_at=?
             WHERE plan_id=? AND execution_status='EXECUTING'
            """,
            (plan_status, finished_at, plan_id),
        )
        if cursor.rowcount != 1:
            raise RollbackPlanError("Plan state changed concurrently.")


def _mark_indeterminate(
    connection: sqlite3.Connection,
    *,
    execution_id: str,
    plan_id: str,
    error: str,
    detail: str,
) -> None:
    finished_at = _now()
    with _transaction(connection):
        execution = _get_execution_row_by_id(connection, execution_id)
        plan = _get_plan_row(connection, plan_id)
        if execution is None:
            raise RollbackPlanError("Execution record not found.")
        if plan is None:
            raise RollbackPlanError("Rollback plan not found.")
        if execution["plan_id"] != plan_id:
            raise RollbackPlanError("Execution does not belong to the rollback plan.")
        if execution["status"] == "SUCCESS" or plan["execution_status"] == "EXECUTED":
            raise RollbackPlanError("Cannot mark a completed execution indeterminate.")
        if execution["status"] not in ("EXECUTING", "INDETERMINATE") or plan[
            "execution_status"
        ] not in ("EXECUTING", "INDETERMINATE"):
            raise RollbackPlanError("Execution is not eligible for indeterminate transition.")
        cursor = connection.execute(
            """
            UPDATE rollback_executions
               SET status='INDETERMINATE', finished_at=?, error=?, detail=?,
                   reconcile_required=1
             WHERE execution_id=? AND status IN ('EXECUTING', 'INDETERMINATE')
            """,
            (finished_at, error, detail, execution_id),
        )
        if cursor.rowcount != 1:
            raise RollbackPlanError("Execution state changed concurrently.")
        connection.execute(
            """
            UPDATE rollback_plans
               SET execution_status='INDETERMINATE', updated_at=?
             WHERE plan_id=? AND execution_status IN ('EXECUTING', 'INDETERMINATE')
            """,
            (finished_at, plan_id),
        )


def _normalize_executor_result(
    result: Any,
) -> tuple[str, Optional[str], Optional[str]]:
    if not isinstance(result, dict):
        return (
            "INDETERMINATE",
            "Executor did not return a result object.",
            "Unsupported executor result; reconciliation required.",
        )
    status = result.get("status")
    if not isinstance(status, str):
        return (
            "INDETERMINATE",
            "Executor result is missing a status.",
            "Unsupported executor result; reconciliation required.",
        )
    normalized = status.upper()
    if normalized not in ("SUCCESS", "FAILED"):
        return (
            "INDETERMINATE",
            f"Unsupported executor status: {status}",
            "Unsupported executor result; reconciliation required.",
        )
    error = result.get("error")
    detail = result.get("detail")
    return (
        normalized,
        str(error) if error is not None else None,
        str(detail) if detail is not None else None,
    )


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
    """Create and persist a rollback plan.

    The plan hash covers the immutable plan and pinned snapshot. Mutable
    execution state is excluded so the hash remains valid across transitions.
    """
    if not isinstance(scope, str) or not scope.strip():
        raise RollbackPlanError("scope is required")
    if not isinstance(workload_id, str) or not workload_id.strip():
        raise RollbackPlanError("workload_id is required")
    if not isinstance(snapshot, ReleaseSnapshot):
        raise RollbackPlanError("snapshot must be a ReleaseSnapshot")
    if (
        snapshot.workload_id != workload_id
        or snapshot.target_generation != target_generation
    ):
        raise RollbackPlanError(
            "snapshot must match the rollback workload and target generation"
        )
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", snapshot.artifact_id):
        raise RollbackPlanError("snapshot artifact_id must be a sha256 digest")
    if (
        not isinstance(target_generation, int)
        or isinstance(target_generation, bool)
        or target_generation < 1
    ):
        raise RollbackPlanError("target_generation must be a positive integer")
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
    plan_hash = compute_rollback_plan_hash(plan)
    plan = dc_replace(plan, plan_hash=plan_hash)

    connection = _connect(_get_store_path())
    try:
        _ensure_schema(connection)
        now = _now()
        with _transaction(connection):
            connection.execute(
                """
                INSERT INTO rollback_plans
                    (plan_id, scope, workload_id, snapshot_json, target_generation,
                     target_node_id, reason, execution_status, approval_required,
                     generated_by_principal_id, generated_at, plan_hash,
                     created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    plan.plan_id,
                    plan.scope,
                    plan.workload_id,
                    json.dumps(_plan_to_dict(plan)["snapshot"], sort_keys=True, separators=(",", ":")),
                    plan.target_generation,
                    plan.target_node_id,
                    plan.reason,
                    plan.execution_status,
                    1 if plan.approval_required else 0,
                    plan.generated_by_principal_id or "",
                    plan.generated_at or "",
                    plan.plan_hash or "",
                    now,
                    now,
                ),
            )
        return plan
    finally:
        connection.close()


def decide_rollback_plan(
    plan: RollbackPlan,
    approver_principal_id: str,
    authorization_store: AuthorizationStore,
    resource_scope: str,
    decision: str,
    detail: str = "",
) -> dict:
    """Record a single approve or reject decision for a rollback plan.

    The persisted plan is authoritative. The approver cannot be the plan
    generator, one decision per plan is enforced, and the decision is recorded
    in the tamper-evident audit chain. A rejection stores an explicit denied
    approval so execution cannot proceed without a separate new plan.
    """
    if not all(
        isinstance(v, str) and v.strip()
        for v in (approver_principal_id, resource_scope)
    ):
        raise RollbackPlanError("approver_principal_id and resource_scope are required")
    if not isinstance(decision, str):
        raise RollbackPlanError("decision must be a string")
    normalized_decision = decision.strip().lower()
    if normalized_decision not in {"approve", "reject"}:
        raise RollbackPlanError("decision must be 'approve' or 'reject'")
    if not isinstance(detail, str):
        raise RollbackPlanError("detail must be a string")

    connection = _connect(_get_store_path())
    try:
        _ensure_schema(connection)
        plan_row = _get_plan_row(connection, plan.plan_id)
        if plan_row is None:
            raise RollbackPlanError("Rollback plan not found.")
        persisted_plan = _row_to_plan(plan_row)

        authorization_store.require(
            approver_principal_id, "rollback.approve", resource_scope
        )

        if persisted_plan.generated_by_principal_id and approver_principal_id == persisted_plan.generated_by_principal_id:
            raise ValueError(
                "Self-approval is prohibited: approver cannot be the plan generator"
            )

        approval_id = str(uuid.uuid4())
        decided_at = _now()
        approved = normalized_decision == "approve"
        with _transaction(connection):
            existing = _get_approval_row(connection, persisted_plan.plan_id)
            if existing is not None:
                raise RollbackPlanError("This plan already has a decision.")
            connection.execute(
                """
                INSERT INTO rollback_approvals
                    (approval_id, plan_id, scope, workload_id, approved,
                     approved_by, approved_at, target_generation, target_node_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    approval_id,
                    persisted_plan.plan_id,
                    persisted_plan.scope,
                    persisted_plan.workload_id,
                    1 if approved else 0,
                    approver_principal_id,
                    decided_at,
                    persisted_plan.target_generation,
                    persisted_plan.target_node_id,
                ),
            )
            authorization_store.record_operation(
                approver_principal_id,
                "rollback.approve" if approved else "rollback.reject",
                f"{resource_scope}/rollback/{persisted_plan.plan_id}",
                "ALLOW" if approved else "DENY",
                {
                    "plan_id": persisted_plan.plan_id,
                    "approval_id": approval_id,
                    "decision": normalized_decision,
                    "detail": detail or None,
                },
            )
        return {
            "approval_id": approval_id,
            "plan_id": persisted_plan.plan_id,
            "scope": persisted_plan.scope,
            "workload_id": persisted_plan.workload_id,
            "approved": approved,
            "approved_by": approver_principal_id,
            "approved_at": decided_at,
            "target_generation": persisted_plan.target_generation,
            "target_node_id": persisted_plan.target_node_id,
        }
    finally:
        connection.close()


def approve_rollback_plan(
    plan: RollbackPlan,
    approver_principal_id: str,
    authorization_store: AuthorizationStore,
    resource_scope: str,
) -> dict:
    """Approve a rollback plan through control-plane authorization.

    The persisted plan is authoritative. Approval is unique per plan, the
    approver cannot be the plan generator, and the decision is recorded in the
    tamper-evident audit chain.
    """
    return decide_rollback_plan(
        plan,
        approver_principal_id,
        authorization_store,
        resource_scope,
        "approve",
    )


def execute_rollback_plan(
    plan_id: str,
    principal_id: str,
    authorization_store: AuthorizationStore,
    resource_scope: str,
    *,
    executor: RollbackExecutor = _MISSING,  # type: ignore[assignment]
) -> dict:
    """Execute an approved rollback plan through an explicit executor.

    The executor is invoked exactly once after a durable EXECUTING claim is
    committed. SUCCESS is persisted only after the executor reports success.
    Executor failures that may have external side effects are recorded as
    INDETERMINATE and require reconciliation; they are never retried
    automatically. Missing/unsupported executors fail closed before any claim.
    """
    if not all(
        isinstance(v, str) and v.strip()
        for v in (plan_id, principal_id, resource_scope)
    ):
        raise RollbackPlanError("plan_id, principal_id, and resource_scope are required")

    connection = _connect(_get_store_path())
    try:
        _ensure_schema(connection)
        plan_row = _get_plan_row(connection, plan_id)
        if plan_row is None:
            raise RollbackPlanError("Rollback plan not found.")
        plan = _row_to_plan(plan_row)

        authorization_store.require(
            principal_id, "rollback.execute", resource_scope
        )

        if executor is _MISSING:
            raise RollbackPlanError("An explicit executor is required.")
        if not callable(executor):
            raise RollbackPlanError(
                "Unsupported rollback executor: executor must be callable."
            )

        if plan.execution_status != "NOT_EXECUTED":
            raise RollbackPlanError("Plan is not eligible for execution.")

        approval_row = _get_approval_row(connection, plan_id)
        if approval_row is None:
            raise RollbackPlanError("No valid approval found.")
        approval = _approval_from_row(approval_row)
        if not approval.get("approved"):
            raise RollbackPlanError("No valid approval found.")
        if (
            approval["scope"] != plan.scope
            or approval["workload_id"] != plan.workload_id
            or approval["target_generation"] != plan.target_generation
            or approval["target_node_id"] != plan.target_node_id
        ):
            raise RollbackPlanError("Approval does not match the rollback plan.")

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

        execution_id = str(uuid.uuid4())
        started_at = _now()
        with _transaction(connection):
            current_plan = _get_plan_row(connection, plan_id)
            if current_plan is None:
                raise RollbackPlanError("Rollback plan not found.")
            if current_plan["execution_status"] != "NOT_EXECUTED":
                raise RollbackPlanError("Plan is not eligible for execution.")
            if _get_execution_row_by_plan(connection, plan_id) is not None:
                raise RollbackPlanError(
                    "Plan already has an execution; duplicate execution rejected."
                )
            current_approval = _get_approval_row(connection, plan_id)
            if current_approval is None or not current_approval["approved"]:
                raise RollbackPlanError("No valid approval found.")
            if (
                current_approval["scope"] != plan.scope
                or current_approval["workload_id"] != plan.workload_id
                or current_approval["target_generation"] != plan.target_generation
                or current_approval["target_node_id"] != plan.target_node_id
            ):
                raise RollbackPlanError("Approval does not match the rollback plan.")
            connection.execute(
                """
                INSERT INTO rollback_executions
                    (execution_id, plan_id, approval_id, scope, workload_id,
                     target_generation, target_node_id, status, started_at,
                     finished_at, error, detail, reconcile_required)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'EXECUTING', ?, NULL, NULL, NULL, 0)
                """,
                (
                    execution_id,
                    plan_id,
                    approval["approval_id"],
                    plan.scope,
                    plan.workload_id,
                    plan.target_generation,
                    plan.target_node_id,
                    started_at,
                ),
            )
            connection.execute(
                """
                UPDATE rollback_plans
                   SET execution_status='EXECUTING', updated_at=?
                 WHERE plan_id=? AND execution_status='NOT_EXECUTED'
                """,
                (started_at, plan_id),
            )

        try:
            authorization_store.record_operation(
                principal_id,
                "rollback.execute",
                f"{resource_scope}/rollback/{plan_id}",
                "ALLOW",
                {
                    "plan_id": plan_id,
                    "scope": plan.scope,
                    "workload_id": plan.workload_id,
                    "approval_id": approval["approval_id"],
                    "execution_id": execution_id,
                    "target_generation": plan.target_generation,
                    "target_node_id": plan.target_node_id,
                    "status": "EXECUTING",
                },
            )
        except Exception as exc:
            _mark_indeterminate(
                connection,
                execution_id=execution_id,
                plan_id=plan_id,
                error=f"Failed to record execution audit: {exc}",
                detail="Executor not invoked; execution requires reconciliation.",
            )
            return _execution_dict(connection, execution_id)

        claim = {
            "execution_id": execution_id,
            "plan_id": plan_id,
            "approval_id": approval["approval_id"],
            "scope": plan.scope,
            "workload_id": plan.workload_id,
            "target_generation": plan.target_generation,
            "target_node_id": plan.target_node_id,
            "started_at": started_at,
        }
        try:
            result = executor(plan, approval, claim)
        except BaseException as exc:
            _mark_indeterminate(
                connection,
                execution_id=execution_id,
                plan_id=plan_id,
                error=f"{type(exc).__name__}: {exc}",
                detail="Executor raised; outcome uncertain; reconciliation required.",
            )
            if isinstance(exc, Exception):
                return _execution_dict(connection, execution_id)
            raise

        execution_status, error, detail = _normalize_executor_result(result)
        if execution_status == "SUCCESS":
            try:
                _finalize_execution(
                    connection,
                    execution_id=execution_id,
                    plan_id=plan_id,
                    execution_status="SUCCESS",
                )
            except Exception as exc:
                _mark_indeterminate(
                    connection,
                    execution_id=execution_id,
                    plan_id=plan_id,
                    error=f"Failed to persist successful execution: {exc}",
                    detail="Executor may have succeeded; reconciliation required.",
                )
                raise
            return _execution_dict(connection, execution_id)

        if execution_status == "FAILED":
            _finalize_execution(
                connection,
                execution_id=execution_id,
                plan_id=plan_id,
                execution_status="FAILED",
                error=error,
                detail=detail,
            )
            return _execution_dict(connection, execution_id)

        _finalize_execution(
            connection,
            execution_id=execution_id,
            plan_id=plan_id,
            execution_status="INDETERMINATE",
            error=error or "Unsupported executor result",
            detail=detail or "Unsupported executor result; reconciliation required.",
            reconcile_required=True,
        )
        return _execution_dict(connection, execution_id)
    finally:
        connection.close()


def _execution_dict(connection: sqlite3.Connection, execution_id: str) -> dict[str, Any]:
    row = _get_execution_row_by_id(connection, execution_id)
    if row is None:
        raise RollbackPlanError("Execution record not found.")
    return _execution_from_row(row)


def reconcile_rollback_execution(
    execution_id: str,
    *,
    principal_id: str,
    authorization_store: AuthorizationStore,
    resource_scope: str,
    outcome: str,
    detail: str = "",
) -> dict[str, Any]:
    """Resolve an interrupted or indeterminate execution after operator review.

    This never invokes the executor and never automatically retries. It records
    an explicit reconciliation decision and audit event. SUCCESS/FAILED require
    an external confirmation; INDETERMINATE leaves the execution indeterminate
    and still requiring reconciliation.
    """
    if not all(
        isinstance(v, str) and v.strip()
        for v in (execution_id, principal_id, resource_scope)
    ):
        raise RollbackPlanError("execution_id, principal_id, and resource_scope are required")
    normalized_outcome = outcome.upper()
    if normalized_outcome not in ("SUCCESS", "FAILED", "INDETERMINATE"):
        raise RollbackPlanError("Unsupported reconciliation outcome.")

    connection = _connect(_get_store_path())
    try:
        _ensure_schema(connection)
        authorization_store.require(
            principal_id, "rollback.execute", resource_scope
        )
        execution = connection.execute(
            "SELECT * FROM rollback_executions WHERE execution_id=?",
            (execution_id,),
        ).fetchone()
        if execution is None:
            raise RollbackPlanError("Execution record not found.")
        plan = _get_plan_row(connection, execution["plan_id"])
        if plan is None:
            raise RollbackPlanError("Rollback plan not found.")
        if execution["status"] not in ("EXECUTING", "INDETERMINATE") or plan[
            "execution_status"
        ] not in ("EXECUTING", "INDETERMINATE"):
            raise RollbackPlanError("Execution is not eligible for reconciliation.")
        if execution["status"] != plan["execution_status"]:
            raise RollbackPlanError("Execution and plan states are inconsistent.")

        finished_at = _now()
        with _transaction(connection):
            current_execution = connection.execute(
                "SELECT * FROM rollback_executions WHERE execution_id=?",
                (execution_id,),
            ).fetchone()
            current_plan = _get_plan_row(connection, execution["plan_id"])
            if current_execution is None or current_plan is None:
                raise RollbackPlanError("Execution or plan disappeared during reconciliation.")
            if current_execution["status"] not in ("EXECUTING", "INDETERMINATE") or current_plan[
                "execution_status"
            ] not in ("EXECUTING", "INDETERMINATE"):
                raise RollbackPlanError("Execution is no longer eligible for reconciliation.")
            if current_execution["status"] != current_plan["execution_status"]:
                raise RollbackPlanError("Execution and plan states are inconsistent.")

            if normalized_outcome == "SUCCESS":
                execution_status, plan_status, reconcile_required = "SUCCESS", "EXECUTED", 0
                error, detail_text = None, detail or "Execution reconciled as successful."
            elif normalized_outcome == "FAILED":
                execution_status, plan_status, reconcile_required = "FAILED", "FAILED", 0
                error, detail_text = detail or "Execution reconciled as failed.", detail
            else:
                execution_status, plan_status, reconcile_required = "INDETERMINATE", "INDETERMINATE", 1
                error, detail_text = detail or "Execution outcome remains uncertain.", detail

            cursor = connection.execute(
                """
                UPDATE rollback_executions
                   SET status=?, finished_at=?, error=?, detail=?, reconcile_required=?
                 WHERE execution_id=? AND status IN ('EXECUTING', 'INDETERMINATE')
                """,
                (
                    execution_status,
                    finished_at,
                    error,
                    detail_text,
                    reconcile_required,
                    execution_id,
                ),
            )
            if cursor.rowcount != 1:
                raise RollbackPlanError("Execution state changed concurrently.")
            connection.execute(
                """
                UPDATE rollback_plans
                   SET execution_status=?, updated_at=?
                 WHERE plan_id=? AND execution_status IN ('EXECUTING', 'INDETERMINATE')
                """,
                (plan_status, finished_at, execution["plan_id"]),
            )
            authorization_store.record_operation(
                principal_id,
                "rollback.reconcile",
                f"{resource_scope}/rollback/{execution['plan_id']}",
                "ALLOW",
                {
                    "plan_id": execution["plan_id"],
                    "execution_id": execution_id,
                    "outcome": normalized_outcome,
                    "reconcile_required": reconcile_required,
                },
            )
        row = connection.execute(
            "SELECT * FROM rollback_executions WHERE execution_id=?",
            (execution_id,),
        ).fetchone()
        if row is None:
            raise RollbackPlanError("Execution record not found.")
        return _execution_from_row(row)
    finally:
        connection.close()


def get_plan(plan_id: str) -> Optional[RollbackPlan]:
    """Look up a durable plan by ID, verifying its pinned hash."""
    connection = _connect(_get_store_path())
    try:
        _ensure_schema(connection)
        row = _get_plan_row(connection, plan_id)
        if row is None:
            return None
        return _row_to_plan(row)
    finally:
        connection.close()


def get_execution(execution_id: str) -> Optional[dict]:
    """Look up a durable execution record by ID."""
    connection = _connect(_get_store_path())
    try:
        _ensure_schema(connection)
        row = _get_execution_row_by_id(connection, execution_id)
        if row is None:
            return None
        return _execution_from_row(row)
    finally:
        connection.close()


def get_approval(plan_id: str) -> Optional[dict]:
    """Look up the durable approval for a plan, if present."""
    connection = _connect(_get_store_path())
    try:
        _ensure_schema(connection)
        row = _get_approval_row(connection, plan_id)
        if row is None:
            return None
        return _approval_from_row(row)
    finally:
        connection.close()


def _public_plan(
    plan: RollbackPlan,
    approval: Optional[dict] = None,
    executions: Optional[list] = None,
) -> dict[str, Any]:
    data = _plan_to_dict(plan)
    data["plan_hash"] = plan.plan_hash
    data["execution_status"] = plan.execution_status
    data["approval"] = approval
    data["executions"] = list(executions or [])
    return data


def _details_for_plan(
    connection: sqlite3.Connection, plan_id: str
) -> Optional[dict[str, Any]]:
    plan_row = _get_plan_row(connection, plan_id)
    if plan_row is None:
        return None
    plan = _row_to_plan(plan_row)
    approval_row = _get_approval_row(connection, plan_id)
    approval = _approval_from_row(approval_row) if approval_row is not None else None
    executions = [
        _execution_from_row(row)
        for row in connection.execute(
            "SELECT * FROM rollback_executions WHERE plan_id=? "
            "ORDER BY started_at DESC, execution_id",
            (plan_id,),
        ).fetchall()
    ]
    return _public_plan(plan, approval, executions)


def get_plan_details(plan_id: str) -> Optional[dict[str, Any]]:
    """Return a plan with its approval and execution history."""
    if not isinstance(plan_id, str) or not plan_id.strip():
        raise RollbackPlanError("plan_id is required")
    connection = _connect(_get_store_path())
    try:
        _ensure_schema(connection)
        return _details_for_plan(connection, plan_id)
    finally:
        connection.close()


def list_plans(
    *,
    scope: Optional[str] = None,
    workload_id: Optional[str] = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """List durable rollback plans with approvals and execution history."""
    if scope is not None and (not isinstance(scope, str) or not scope.strip()):
        raise RollbackPlanError("scope must be a non-empty string")
    if workload_id is not None and (
        not isinstance(workload_id, str) or not workload_id.strip()
    ):
        raise RollbackPlanError("workload_id must be a non-empty string")
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 200:
        raise RollbackPlanError("limit must be an integer between 1 and 200")

    clauses, values = [], []
    if scope is not None:
        clauses.append("scope=?")
        values.append(scope)
    if workload_id is not None:
        clauses.append("workload_id=?")
        values.append(workload_id)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    connection = _connect(_get_store_path())
    try:
        _ensure_schema(connection)
        rows = connection.execute(
            "SELECT * FROM rollback_plans" + where +
            " ORDER BY created_at DESC, plan_id LIMIT ?",
            (*values, limit),
        ).fetchall()
        results = []
        for row in rows:
            plan = _row_to_plan(row)
            approval_row = _get_approval_row(connection, plan.plan_id)
            approval = (
                _approval_from_row(approval_row) if approval_row is not None else None
            )
            executions = [
                _execution_from_row(execution_row)
                for execution_row in connection.execute(
                    "SELECT * FROM rollback_executions WHERE plan_id=? "
                    "ORDER BY started_at DESC, execution_id",
                    (plan.plan_id,),
                ).fetchall()
            ]
            results.append(_public_plan(plan, approval, executions))
        return results
    finally:
        connection.close()


def list_executions(
    *,
    scope: Optional[str] = None,
    plan_id: Optional[str] = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """List durable rollback executions with optional scope/plan filters."""
    if scope is not None and (not isinstance(scope, str) or not scope.strip()):
        raise RollbackPlanError("scope must be a non-empty string")
    if plan_id is not None and (not isinstance(plan_id, str) or not plan_id.strip()):
        raise RollbackPlanError("plan_id must be a non-empty string")
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 200:
        raise RollbackPlanError("limit must be an integer between 1 and 200")

    clauses, values = [], []
    if scope is not None:
        clauses.append("scope=?")
        values.append(scope)
    if plan_id is not None:
        clauses.append("plan_id=?")
        values.append(plan_id)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    connection = _connect(_get_store_path())
    try:
        _ensure_schema(connection)
        rows = connection.execute(
            "SELECT * FROM rollback_executions" + where +
            " ORDER BY started_at DESC, execution_id LIMIT ?",
            (*values, limit),
        ).fetchall()
        return [_execution_from_row(row) for row in rows]
    finally:
        connection.close()


def reset_default_store() -> None:
    """Reset the configured rollback database for test isolation.

    This clears plan/approval/execution rows but preserves the schema and file.
    It is a test/reset operation; production code should not call it.
    """
    path = _get_store_path()
    connection = _connect(path)
    try:
        _ensure_schema(connection)
        with _transaction(connection):
            connection.execute("DELETE FROM rollback_executions")
            connection.execute("DELETE FROM rollback_approvals")
            connection.execute("DELETE FROM rollback_plans")
    finally:
        connection.close()


def configure_rollback_store(path: Optional[str] = None) -> str:
    """Configure the durable rollback SQLite database and ensure its schema.

    Pass None to use the default per-process temporary database (or
    AEGIS_ROLLBACK_PLANS_DB when set). Durable/production use should pass an
    explicit file-backed path.
    """
    global _store_path
    with _config_lock:
        if path is None or str(path).strip() == "":
            resolved = _default_database_path()
        else:
            raw = str(path)
            if raw == ":memory:":
                raise ValueError(
                    "Rollback state requires a file-backed SQLite path; "
                    ":memory: is not durable across connections."
                )
            resolved = os.path.abspath(os.path.expanduser(raw))
        _store_path = resolved
        connection = _connect(resolved)
        try:
            _ensure_schema(connection)
        finally:
            connection.close()
        return resolved


def compute_rollback_plan_hash(plan: RollbackPlan) -> str:
    """Compute the canonical SHA-256 hash of the immutable rollback plan."""
    plan_dict = _plan_to_dict(plan)
    plan_dict.pop("plan_hash", None)
    canonical = json.dumps(plan_dict, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_rollback_plan_hash(plan: RollbackPlan) -> bool:
    """Verify that the plan hash matches the immutable plan fields."""
    if not plan.plan_hash or not isinstance(plan.plan_hash, str):
        return False
    if len(plan.plan_hash) != 64:
        return False
    return compute_rollback_plan_hash(plan) == plan.plan_hash