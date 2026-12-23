"""Durable project, environment, and service catalogue for the AEGIS developer platform.

This store contains deployment intent, not execution authority. Secrets are
referenced by ID/version and are never stored in service definitions.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import re
import sqlite3
import threading
from typing import Any, Mapping, Optional


_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_SERVICE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class DeveloperPlatformError(RuntimeError):
    """Invalid developer-platform operation or missing resource."""


@dataclass(frozen=True)
class Project:
    project_id: str
    name: str
    description: str
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class Environment:
    project_id: str
    environment_id: str
    name: str
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class ServiceDefinition:
    project_id: str
    environment_id: str
    service_id: str
    definition: Mapping[str, Any]
    revision: int
    created_at: str
    updated_at: str


def _identifier(value: str, label: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ValueError(f"{label} must be 1-64 safe identifier characters")
    return value


def _text(value: str, label: str, maximum: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise ValueError(f"{label} must be a non-empty string of at most {maximum} characters")
    return value.strip()


def validate_service_definition(value: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError("service definition must be an object")
    allowed = {
        "context_path", "dockerfile", "workload_id", "node_id",
        "generation", "config", "readiness_probe",
    }
    if set(value) - allowed:
        raise ValueError("service definition contains unsupported fields")
    required = {"context_path", "workload_id", "node_id", "generation", "config"}
    if not required.issubset(value):
        raise ValueError("service definition is missing required fields")
    result = dict(value)
    result["context_path"] = _text(result["context_path"], "context_path", 4096)
    result["dockerfile"] = _text(result.get("dockerfile", "Dockerfile"), "dockerfile", 256)
    if result["dockerfile"].startswith(("/", "\\")) or ".." in result["dockerfile"].replace("\\", "/").split("/"):
        raise ValueError("dockerfile must be a relative path without parent traversal")
    result["workload_id"] = _identifier(result["workload_id"], "workload_id")
    result["node_id"] = _text(result["node_id"], "node_id", 128)
    generation = result["generation"]
    if not isinstance(generation, int) or isinstance(generation, bool) or generation < 1:
        raise ValueError("generation must be a positive integer")
    config = result["config"]
    if not isinstance(config, Mapping):
        raise ValueError("config must be an object")
    config = dict(config)
    if "env" in config:
        raise ValueError("plaintext environment values are not stored in service definitions; use secret_refs")
    # Validate the config shape using the same deployment contract at request time.
    if "secret_refs" in config and not isinstance(config["secret_refs"], Mapping):
        raise ValueError("config.secret_refs must be an object")
    result["config"] = config
    readiness = result.get("readiness_probe")
    if readiness not in (None, "oci_healthcheck"):
        raise ValueError("readiness_probe must be oci_healthcheck when provided")
    if readiness is not None:
        result["readiness_probe"] = readiness
    return result


class DeveloperPlatformStore:
    """SQLite-backed developer resource catalogue with atomic revisions."""

    def __init__(self, database: str = ":memory:", *, clock=None):
        import datetime
        from datetime import timezone
        self._clock = clock or (lambda: datetime.datetime.now(timezone.utc))
        self._db = sqlite3.connect(database, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._db.execute("PRAGMA foreign_keys=ON")
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS developer_projects (
                    project_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS developer_environments (
                    project_id TEXT NOT NULL,
                    environment_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(project_id, environment_id),
                    FOREIGN KEY(project_id) REFERENCES developer_projects(project_id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS developer_services (
                    project_id TEXT NOT NULL,
                    environment_id TEXT NOT NULL,
                    service_id TEXT NOT NULL,
                    definition_json TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(project_id, environment_id, service_id),
                    FOREIGN KEY(project_id, environment_id)
                        REFERENCES developer_environments(project_id, environment_id) ON DELETE CASCADE
                );
            """)

    def _now(self) -> str:
        value = self._clock()
        if not hasattr(value, "isoformat"):
            raise ValueError("clock must return a datetime")
        return value.isoformat()

    @staticmethod
    def _project(row) -> Project:
        return Project(row["project_id"], row["name"], row["description"], row["created_at"], row["updated_at"])

    @staticmethod
    def _environment(row) -> Environment:
        return Environment(row["project_id"], row["environment_id"], row["name"], row["created_at"], row["updated_at"])

    @staticmethod
    def _service(row) -> ServiceDefinition:
        return ServiceDefinition(
            row["project_id"], row["environment_id"], row["service_id"],
            json.loads(row["definition_json"]), row["revision"],
            row["created_at"], row["updated_at"],
        )

    def create_project(self, project_id: str, name: str, description: str = "") -> Project:
        project_id = _identifier(project_id, "project_id")
        name = _text(name, "name", 120)
        if not isinstance(description, str) or len(description) > 2000:
            raise ValueError("description must be a string of at most 2000 characters")
        now = self._now()
        with self._lock:
            try:
                self._db.execute(
                    "INSERT INTO developer_projects VALUES (?, ?, ?, ?, ?)",
                    (project_id, name, description, now, now),
                )
            except sqlite3.IntegrityError as exc:
                raise DeveloperPlatformError("project already exists") from exc
            return self.get_project(project_id)

    def get_project(self, project_id: str) -> Project:
        project_id = _identifier(project_id, "project_id")
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM developer_projects WHERE project_id=?", (project_id,)
            ).fetchone()
        if row is None:
            raise KeyError(project_id)
        return self._project(row)

    def list_projects(self) -> tuple[Project, ...]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM developer_projects ORDER BY project_id"
            ).fetchall()
        return tuple(self._project(row) for row in rows)

    def delete_project(self, project_id: str) -> bool:
        project_id = _identifier(project_id, "project_id")
        with self._lock:
            cursor = self._db.execute("DELETE FROM developer_projects WHERE project_id=?", (project_id,))
            return cursor.rowcount == 1

    def create_environment(self, project_id: str, environment_id: str, name: str) -> Environment:
        project_id = _identifier(project_id, "project_id")
        environment_id = _identifier(environment_id, "environment_id")
        name = _text(name, "name", 120)
        now = self._now()
        with self._lock:
            if self._db.execute("SELECT 1 FROM developer_projects WHERE project_id=?", (project_id,)).fetchone() is None:
                raise KeyError(project_id)
            try:
                self._db.execute(
                    "INSERT INTO developer_environments VALUES (?, ?, ?, ?, ?)",
                    (project_id, environment_id, name, now, now),
                )
            except sqlite3.IntegrityError as exc:
                raise DeveloperPlatformError("environment already exists") from exc
            return self.get_environment(project_id, environment_id)

    def get_environment(self, project_id: str, environment_id: str) -> Environment:
        project_id = _identifier(project_id, "project_id")
        environment_id = _identifier(environment_id, "environment_id")
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM developer_environments WHERE project_id=? AND environment_id=?",
                (project_id, environment_id),
            ).fetchone()
        if row is None:
            raise KeyError((project_id, environment_id))
        return self._environment(row)

    def list_environments(self, project_id: str) -> tuple[Environment, ...]:
        project_id = _identifier(project_id, "project_id")
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM developer_environments WHERE project_id=? ORDER BY environment_id",
                (project_id,),
            ).fetchall()
        return tuple(self._environment(row) for row in rows)

    def delete_environment(self, project_id: str, environment_id: str) -> bool:
        project_id = _identifier(project_id, "project_id")
        environment_id = _identifier(environment_id, "environment_id")
        with self._lock:
            cursor = self._db.execute(
                "DELETE FROM developer_environments WHERE project_id=? AND environment_id=?",
                (project_id, environment_id),
            )
            return cursor.rowcount == 1

    def put_service(self, project_id: str, environment_id: str, service_id: str, definition: Mapping[str, Any]) -> ServiceDefinition:
        project_id = _identifier(project_id, "project_id")
        environment_id = _identifier(environment_id, "environment_id")
        service_id = _identifier(service_id, "service_id")
        normalized = validate_service_definition(definition)
        encoded = json.dumps(normalized, sort_keys=True, separators=(",", ":"))
        now = self._now()
        with self._lock:
            if self._db.execute(
                "SELECT 1 FROM developer_environments WHERE project_id=? AND environment_id=?",
                (project_id, environment_id),
            ).fetchone() is None:
                raise KeyError((project_id, environment_id))
            row = self._db.execute(
                "SELECT revision, created_at FROM developer_services WHERE project_id=? AND environment_id=? AND service_id=?",
                (project_id, environment_id, service_id),
            ).fetchone()
            revision = 1 if row is None else row["revision"] + 1
            created = now if row is None else row["created_at"]
            self._db.execute("""
                INSERT INTO developer_services
                    (project_id, environment_id, service_id, definition_json, revision, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project_id, environment_id, service_id) DO UPDATE SET
                    definition_json=excluded.definition_json,
                    revision=excluded.revision,
                    updated_at=excluded.updated_at
            """, (project_id, environment_id, service_id, encoded, revision, created, now))
            return self.get_service(project_id, environment_id, service_id)

    def get_service(self, project_id: str, environment_id: str, service_id: str) -> ServiceDefinition:
        project_id = _identifier(project_id, "project_id")
        environment_id = _identifier(environment_id, "environment_id")
        service_id = _identifier(service_id, "service_id")
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM developer_services WHERE project_id=? AND environment_id=? AND service_id=?",
                (project_id, environment_id, service_id),
            ).fetchone()
        if row is None:
            raise KeyError((project_id, environment_id, service_id))
        return self._service(row)

    def list_services(self, project_id: str, environment_id: str) -> tuple[ServiceDefinition, ...]:
        project_id = _identifier(project_id, "project_id")
        environment_id = _identifier(environment_id, "environment_id")
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM developer_services WHERE project_id=? AND environment_id=? ORDER BY service_id",
                (project_id, environment_id),
            ).fetchall()
        return tuple(self._service(row) for row in rows)

    def delete_service(self, project_id: str, environment_id: str, service_id: str) -> bool:
        project_id = _identifier(project_id, "project_id")
        environment_id = _identifier(environment_id, "environment_id")
        service_id = _identifier(service_id, "service_id")
        with self._lock:
            cursor = self._db.execute(
                "DELETE FROM developer_services WHERE project_id=? AND environment_id=? AND service_id=?",
                (project_id, environment_id, service_id),
            )
            return cursor.rowcount == 1

    def close(self) -> None:
        with self._lock:
            self._db.close()
