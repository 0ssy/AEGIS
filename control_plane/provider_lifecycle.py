"""Durable, idempotent provider resource lifecycle for AEGIS-managed resources.

The lifecycle ledger is intentionally conservative: a process crash while an
external side effect is in progress leaves an inspectable RUNNING operation.
It is never replayed automatically because the provider may have completed
the side effect before the process died.
"""
from __future__ import annotations

from dataclasses import asdict, is_dataclass
from enum import Enum
import json
import sqlite3
import threading
import time
from typing import Any, Mapping


class ProviderLifecycleError(RuntimeError):
    pass


class ProviderOperationStore:
    OPERATIONS = {
        "provision_volume", "delete_volume", "create_snapshot",
        "delete_snapshot", "create_backup", "delete_backup", "restore_backup",
    }

    def __init__(self, database: str, adapters: Mapping[str, Any], *,
                 max_active_volumes: int = 1000,
                 max_total_capacity_bytes: int = 1 << 50):
        if not database:
            raise ValueError("database path is required")
        if not isinstance(max_active_volumes, int) or isinstance(max_active_volumes, bool) or max_active_volumes < 1:
            raise ValueError("max_active_volumes must be a positive integer")
        if not isinstance(max_total_capacity_bytes, int) or isinstance(max_total_capacity_bytes, bool) or max_total_capacity_bytes < 1:
            raise ValueError("max_total_capacity_bytes must be a positive integer")
        self.database = str(database)
        self.adapters = adapters
        self.max_active_volumes = max_active_volumes
        self.max_total_capacity_bytes = max_total_capacity_bytes
        self._lock = threading.RLock()
        with self._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS provider_operations(
                operation_id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                provider_id TEXT NOT NULL,
                operation TEXT NOT NULL,
                request_json TEXT NOT NULL,
                state TEXT NOT NULL,
                result_json TEXT,
                error TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS provider_resources(
                provider_id TEXT NOT NULL,
                scope TEXT NOT NULL,
                resource_id TEXT NOT NULL,
                capacity_bytes INTEGER NOT NULL,
                state TEXT NOT NULL,
                updated_at REAL NOT NULL,
                PRIMARY KEY(provider_id,scope,resource_id)
            )""")

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=10000")
        if self.database != ":memory:":
            db.execute("PRAGMA journal_mode=WAL")
        return _Connection(db)

    @staticmethod
    def _serialize(value):
        if is_dataclass(value):
            return ProviderOperationStore._serialize(asdict(value))
        if isinstance(value, Enum):
            return value.value
        if isinstance(value, Mapping):
            return {str(k): ProviderOperationStore._serialize(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [ProviderOperationStore._serialize(v) for v in value]
        if value is None or isinstance(value, (str, int, float, bool)):
            return value
        raise ProviderLifecycleError("provider result is not JSON-compatible")

    @staticmethod
    def _validate_text(value, name, limit=256):
        if not isinstance(value, str) or not value.strip() or len(value) > limit:
            raise ValueError(f"{name} must be a non-empty string of at most {limit} characters")
        if any(ord(ch) < 32 for ch in value):
            raise ValueError(f"{name} contains control characters")
        return value

    def execute(self, *, provider_id: str, operation: str, idempotency_key: str,
                scope: str, resource_id: str | None = None,
                capacity_bytes: int | None = None,
                snapshot_id: str | None = None, backup_id: str | None = None) -> dict:
        provider_id = self._validate_text(provider_id, "provider_id")
        operation = self._validate_text(operation, "operation", 64)
        idempotency_key = self._validate_text(idempotency_key, "idempotency_key", 256)
        scope = self._validate_text(scope, "scope")
        if operation not in self.OPERATIONS:
            raise ValueError("unsupported provider lifecycle operation")
        adapter = self.adapters.get(provider_id)
        if adapter is None:
            raise ProviderLifecycleError("provider adapter is not available")
        if operation in {"provision_volume", "delete_volume", "create_snapshot", "restore_backup"}:
            resource_id = self._validate_text(resource_id, "resource_id")
        if operation == "provision_volume":
            if not isinstance(capacity_bytes, int) or isinstance(capacity_bytes, bool) or capacity_bytes < 1:
                raise ValueError("capacity_bytes must be a positive integer")
        if operation in {"create_snapshot", "delete_snapshot", "create_backup"}:
            snapshot_id = self._validate_text(snapshot_id, "snapshot_id")
        if operation in {"create_backup", "delete_backup", "restore_backup"}:
            backup_id = self._validate_text(backup_id, "backup_id")
        request = {
            "provider_id": provider_id, "operation": operation, "scope": scope,
            "resource_id": resource_id, "capacity_bytes": capacity_bytes,
            "snapshot_id": snapshot_id, "backup_id": backup_id,
        }
        request_json = json.dumps(request, sort_keys=True, separators=(",", ":"))
        now = time.time()
        operation_id = "op-" + __import__("hashlib").sha256(
            (provider_id + "\0" + idempotency_key).encode()
        ).hexdigest()[:32]
        with self._lock, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT * FROM provider_operations WHERE idempotency_key=?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                if existing["request_json"] != request_json:
                    db.execute("ROLLBACK")
                    raise ProviderLifecycleError("idempotency key was already used for a different request")
                db.execute("COMMIT")
                return self._operation(existing)
            if operation == "provision_volume":
                row = db.execute("""SELECT COUNT(*) AS count, COALESCE(SUM(capacity_bytes),0) AS bytes
                    FROM provider_resources WHERE provider_id=? AND state IN ('PROVISIONING','ACTIVE')""",
                    (provider_id,)).fetchone()
                if row["count"] >= self.max_active_volumes or row["bytes"] + capacity_bytes > self.max_total_capacity_bytes:
                    db.execute("ROLLBACK")
                    raise ProviderLifecycleError("provider volume quota would be exceeded")
                cur = db.execute("""INSERT INTO provider_resources VALUES(?,?,?,?,?,?)
                    ON CONFLICT(provider_id,scope,resource_id) DO UPDATE SET
                        capacity_bytes=excluded.capacity_bytes,state='PROVISIONING',updated_at=excluded.updated_at
                    WHERE provider_resources.state IN ('FAILED','DELETED')""",
                    (provider_id, scope, resource_id, capacity_bytes, "PROVISIONING", now))
                if cur.rowcount != 1:
                    db.execute("ROLLBACK")
                    raise ProviderLifecycleError("volume is already registered or provisioning")
            elif operation == "delete_volume":
                cur = db.execute("""UPDATE provider_resources SET state='DELETING',updated_at=?
                    WHERE provider_id=? AND scope=? AND resource_id=? AND state='ACTIVE'""",
                    (now, provider_id, scope, resource_id))
                if cur.rowcount != 1:
                    db.execute("ROLLBACK")
                    raise ProviderLifecycleError("volume is not registered as active in the provider lifecycle ledger")
            db.execute("""INSERT INTO provider_operations VALUES(?,?,?,?,?,'RUNNING',NULL,NULL,?,?)""",
                (operation_id, idempotency_key, provider_id, operation, request_json, now, now))
            db.execute("COMMIT")
        try:
            result = self._invoke(adapter, operation, request)
            result_json = json.dumps(self._serialize(result), sort_keys=True, separators=(",", ":"))
        except Exception as exc:
            with self._lock, self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("""UPDATE provider_operations SET state='FAILED',error=?,updated_at=?
                    WHERE operation_id=? AND state='RUNNING'""",
                    (type(exc).__name__ + ": provider operation failed", time.time(), operation_id))
                if operation == "provision_volume":
                    db.execute("""UPDATE provider_resources SET state='FAILED',updated_at=?
                        WHERE provider_id=? AND scope=? AND resource_id=?""",
                        (time.time(), provider_id, scope, resource_id))
                elif operation == "delete_volume":
                    db.execute("""UPDATE provider_resources SET state='ACTIVE',updated_at=?
                        WHERE provider_id=? AND scope=? AND resource_id=? AND state='DELETING'""",
                        (time.time(), provider_id, scope, resource_id))
                db.execute("COMMIT")
            raise ProviderLifecycleError("provider operation failed; inspect the durable operation record") from exc
        with self._lock, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""UPDATE provider_operations SET state='SUCCEEDED',result_json=?,updated_at=?
                WHERE operation_id=? AND state='RUNNING'""",
                (result_json, time.time(), operation_id))
            if operation == "provision_volume":
                db.execute("""UPDATE provider_resources SET state='ACTIVE',updated_at=?
                    WHERE provider_id=? AND scope=? AND resource_id=? AND state='PROVISIONING'""",
                    (time.time(), provider_id, scope, resource_id))
            elif operation == "delete_volume":
                db.execute("""UPDATE provider_resources SET state='DELETED',updated_at=?
                    WHERE provider_id=? AND scope=? AND resource_id=? AND state='DELETING'""",
                    (time.time(), provider_id, scope, resource_id))
            db.execute("COMMIT")
        return {
            "operation_id": operation_id, "idempotency_key": idempotency_key,
            "provider_id": provider_id, "operation": operation,
            "state": "SUCCEEDED", "request": request, "result": json.loads(result_json), "error": None,
        }

    @staticmethod
    def _invoke(adapter, operation, request):
        methods = {
            "provision_volume": ("provision_volume", (request["scope"], request["resource_id"], request["capacity_bytes"])),
            "delete_volume": ("delete_volume", (request["scope"], request["resource_id"])),
            "create_snapshot": ("create_snapshot", (request["scope"], request["resource_id"])),
            "delete_snapshot": ("delete_snapshot", (request["snapshot_id"],)),
            "create_backup": ("create_backup", (request["snapshot_id"], request["backup_id"])),
            "delete_backup": ("delete_backup", (request["backup_id"],)),
            "restore_backup": ("restore_backup", (request["backup_id"], request["resource_id"])),
        }
        method_name, args = methods[operation]
        method = getattr(adapter, method_name, None)
        if not callable(method):
            raise ProviderLifecycleError("provider does not implement the requested lifecycle operation")
        return method(*args)

    @staticmethod
    def _operation(row):
        return {
            "operation_id": row["operation_id"], "idempotency_key": row["idempotency_key"],
            "provider_id": row["provider_id"], "operation": row["operation"],
            "state": row["state"], "request": json.loads(row["request_json"]),
            "result": json.loads(row["result_json"]) if row["result_json"] else None,
            "error": row["error"],
        }

    def get_by_idempotency_key(self, key: str) -> dict:
        key = self._validate_text(key, "idempotency_key", 256)
        with self._connect() as db:
            row = db.execute("SELECT * FROM provider_operations WHERE idempotency_key=?", (key,)).fetchone()
        if row is None:
            raise ProviderLifecycleError("provider operation not found")
        return self._operation(row)

    def reconcile(self, *, provider_id: str, operation_id: str, scope: str) -> dict:
        provider_id = self._validate_text(provider_id, "provider_id")
        operation_id = self._validate_text(operation_id, "operation_id")
        scope = self._validate_text(scope, "scope")
        adapter = self.adapters.get(provider_id)
        verifier = getattr(adapter, "verify_operation", None)
        if not callable(verifier):
            raise ProviderLifecycleError("provider does not support safe operation reconciliation")
        with self._connect() as db:
            row = db.execute("SELECT * FROM provider_operations WHERE operation_id=? AND provider_id=?",
                             (operation_id, provider_id)).fetchone()
        if row is None:
            raise ProviderLifecycleError("provider operation not found")
        operation = self._operation(row)
        if operation["request"]["scope"] != scope:
            raise ProviderLifecycleError("provider operation does not belong to the requested scope")
        if operation["state"] != "RUNNING":
            return operation
        try:
            observed = verifier(operation)
        except Exception as exc:
            raise ProviderLifecycleError("provider reconciliation check failed") from exc
        if not isinstance(observed, dict) or observed.get("state") not in {"SUCCEEDED", "FAILED", "UNKNOWN"}:
            raise ProviderLifecycleError("provider returned an invalid reconciliation result")
        state = observed["state"]
        if state == "UNKNOWN":
            return operation
        result_json = json.dumps(self._serialize(observed.get("result")), sort_keys=True, separators=(",", ":"))
        with self._lock, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute("SELECT state FROM provider_operations WHERE operation_id=?", (operation_id,)).fetchone()
            if current is None or current["state"] != "RUNNING":
                db.execute("ROLLBACK")
                raise ProviderLifecycleError("provider operation changed during reconciliation")
            db.execute("UPDATE provider_operations SET state=?,result_json=?,error=?,updated_at=? WHERE operation_id=?",
                       (state, result_json, None if state == "SUCCEEDED" else "provider confirmed operation failure", time.time(), operation_id))
            kind = operation["operation"]
            resource_id = operation["request"].get("resource_id")
            if kind == "provision_volume" and resource_id:
                resource_state = "ACTIVE" if state == "SUCCEEDED" else "FAILED"
                db.execute("UPDATE provider_resources SET state=?,updated_at=? WHERE provider_id=? AND scope=? AND resource_id=?",
                           (resource_state, time.time(), provider_id, scope, resource_id))
            elif kind == "delete_volume" and resource_id:
                resource_state = "DELETED" if state == "SUCCEEDED" else "ACTIVE"
                db.execute("UPDATE provider_resources SET state=?,updated_at=? WHERE provider_id=? AND scope=? AND resource_id=?",
                           (resource_state, time.time(), provider_id, scope, resource_id))
            db.execute("COMMIT")
        return self.get_by_idempotency_key(operation["idempotency_key"])

    def list_operations(self, *, limit: int = 100, state: str | None = None, scope: str | None = None) -> list[dict]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        if state is not None and state not in {"RUNNING", "SUCCEEDED", "FAILED"}:
            raise ValueError("invalid operation state")
        if scope is not None and (not isinstance(scope, str) or not scope.strip()):
            raise ValueError("scope must be a non-empty string")
        clauses, params = [], []
        if state is not None:
            clauses.append("state=?")
            params.append(state)
        if scope is not None:
            clauses.append("json_extract(request_json,'$.scope')=?")
            params.append(scope)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self._connect() as db:
            rows = db.execute("SELECT * FROM provider_operations" + where + " ORDER BY created_at DESC LIMIT ?",
                              (*params, limit)).fetchall()
        return [self._operation(row) for row in rows]


class _Connection:
    def __init__(self, db):
        self.db = db
    def __enter__(self):
        return self.db
    def __exit__(self, exc_type, exc, tb):
        if exc_type is not None:
            self.db.rollback()
        self.db.close()
