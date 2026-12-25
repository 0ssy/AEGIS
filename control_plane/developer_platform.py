"""Durable project, environment, and service catalogue for the AEGIS developer platform.

This store contains deployment intent, not execution authority. Secrets are
referenced by ID/version and are never stored in service definitions.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import hashlib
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
        "generation", "config", "readiness_probe", "source", "artifact_id",
    }
    if set(value) - allowed:
        raise ValueError("service definition contains unsupported fields")
    required = {"workload_id", "node_id", "generation", "config"}
    if not required.issubset(value):
        raise ValueError("service definition is missing required fields")
    result = dict(value)
    artifact_id = result.get("artifact_id")
    if artifact_id is not None and (
        not isinstance(artifact_id, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", artifact_id)
    ):
        raise ValueError("artifact_id must be an immutable sha256 image ID")
    if "context_path" in result:
        result["context_path"] = _text(result["context_path"], "context_path", 4096)
    elif artifact_id is None:
        raise ValueError("context_path is required unless an immutable artifact_id is pinned")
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
    source = result.get("source")
    if source is not None:
        if not isinstance(source, Mapping) or set(source) != {"type", "repository", "revision"}:
            raise ValueError("source must contain exactly type, repository, and revision")
        if source.get("type") != "git":
            raise ValueError("source.type must be git")
        repository = _text(source.get("repository"), "source.repository", 4096)
        revision = source.get("revision")
        if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-fA-F]{40,64}", revision):
            raise ValueError("source.revision must be a full Git commit SHA")
        result["source"] = {"type": "git", "repository": repository, "revision": revision.lower()}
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
                CREATE TABLE IF NOT EXISTS developer_deployments (
                    deployment_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project_id TEXT NOT NULL,
                    environment_id TEXT NOT NULL,
                    service_id TEXT NOT NULL,
                    service_revision INTEGER NOT NULL,
                    build_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    target_node_id TEXT,
                    artifact_id TEXT,
                    reason TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_developer_deployments_service
                    ON developer_deployments(project_id, environment_id, service_id, deployment_id DESC);
            """)
            columns = {row["name"] for row in self._db.execute("PRAGMA table_info(developer_deployments)")}
            for name, definition in (
                ("source_revision", "TEXT"),
                ("manifest_json", "TEXT"),
                ("manifest_sha256", "TEXT"),
            ):
                if name not in columns:
                    self._db.execute("ALTER TABLE developer_deployments ADD COLUMN " + name + " " + definition)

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
            if self._db.execute(
                "SELECT 1 FROM developer_projects WHERE project_id=?", (project_id,)
            ).fetchone() is None:
                raise KeyError(project_id)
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
            if self._db.execute(
                "SELECT 1 FROM developer_environments WHERE project_id=? AND environment_id=?",
                (project_id, environment_id),
            ).fetchone() is None:
                raise KeyError((project_id, environment_id))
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

    def promote_service(
        self, project_id: str, source_environment_id: str,
        target_environment_id: str, service_id: str,
        *, target_generation: Optional[int] = None,
    ) -> ServiceDefinition:
        source = self.get_service(project_id, source_environment_id, service_id)
        self.get_environment(project_id, target_environment_id)
        definition = dict(source.definition)
        current = None
        try:
            current = self.get_service(project_id, target_environment_id, service_id)
        except KeyError:
            pass
        minimum_generation = max(
            int(definition["generation"]),
            (int(current.definition["generation"]) + 1) if current else 1,
        )
        generation = minimum_generation if target_generation is None else target_generation
        if not isinstance(generation, int) or isinstance(generation, bool) or generation < minimum_generation:
            raise ValueError("target_generation must be newer than the target environment service")
        definition["generation"] = generation
        return self.put_service(project_id, target_environment_id, service_id, definition)

    def record_deployment(
        self, *, project_id: str, environment_id: str, service_id: str,
        service_revision: int, build_id: str, status: str,
        generation: int, target_node_id: Optional[str],
        artifact_id: Optional[str] = None, reason: Optional[str] = None,
        source_revision: Optional[str] = None,
        manifest: Optional[Mapping[str, Any]] = None,
        manifest_sha256: Optional[str] = None,
    ) -> dict[str, Any]:
        if not isinstance(status, str) or not status or len(status) > 64:
            raise ValueError("deployment status is invalid")
        if not isinstance(service_revision, int) or isinstance(service_revision, bool) or service_revision < 1:
            raise ValueError("service_revision must be positive")
        if not isinstance(generation, int) or isinstance(generation, bool) or generation < 1:
            raise ValueError("generation must be positive")
        if not isinstance(build_id, str) or not build_id:
            raise ValueError("build_id is required")
        if source_revision is not None and (
            not isinstance(source_revision, str)
            or not re.fullmatch(r"[0-9a-f]{40,64}", source_revision)
        ):
            raise ValueError("source_revision must be a full lowercase Git commit SHA")
        if artifact_id is not None and (
            not isinstance(artifact_id, str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", artifact_id)
        ):
            raise ValueError("artifact_id must be an immutable sha256 image ID")
        if manifest is not None:
            if not isinstance(manifest, Mapping):
                raise ValueError("manifest must be an object")
            encoded_manifest = json.dumps(
                dict(manifest), sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
            calculated_digest = hashlib.sha256(encoded_manifest).hexdigest()
            if manifest_sha256 != calculated_digest:
                raise ValueError("manifest_sha256 does not match canonical manifest")
        elif manifest_sha256 is not None:
            raise ValueError("manifest_sha256 requires a manifest")
        now = self._now()
        payload = {
            "project_id": project_id, "environment_id": environment_id,
            "service_id": service_id, "service_revision": service_revision,
            "build_id": build_id, "status": status, "generation": generation,
            "target_node_id": target_node_id, "artifact_id": artifact_id,
            "reason": str(reason)[:1000] if reason is not None else None,
            "source_revision": source_revision,
            "manifest_json": json.dumps(dict(manifest), sort_keys=True, separators=(",", ":")) if manifest is not None else None,
            "manifest_sha256": manifest_sha256,
            "created_at": now,
        }
        with self._lock:
            cursor = self._db.execute(
                """INSERT INTO developer_deployments(
                    project_id,environment_id,service_id,service_revision,build_id,
                    status,generation,target_node_id,artifact_id,reason,source_revision,
                    manifest_json,manifest_sha256,created_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                tuple(payload[key] for key in (
                    "project_id","environment_id","service_id","service_revision",
                    "build_id","status","generation","target_node_id","artifact_id",
                    "reason","source_revision","manifest_json","manifest_sha256","created_at",
                )),
            )
            payload["deployment_id"] = cursor.lastrowid
        return payload

    def list_deployments(
        self, project_id: str, environment_id: str, service_id: str,
        *, limit: int = 50, after_id: Optional[int] = None,
    ) -> tuple[dict[str, Any], ...]:
        project_id = _identifier(project_id, "project_id")
        environment_id = _identifier(environment_id, "environment_id")
        service_id = _identifier(service_id, "service_id")
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 200:
            raise ValueError("limit must be between 1 and 200")
        if after_id is not None and (
            not isinstance(after_id, int) or isinstance(after_id, bool) or after_id < 0
        ):
            raise ValueError("after_id must be a non-negative integer")
        with self._lock:
            if after_id is None:
                rows = self._db.execute(
                    """SELECT * FROM developer_deployments
                       WHERE project_id=? AND environment_id=? AND service_id=?
                       ORDER BY deployment_id DESC LIMIT ?""",
                    (project_id, environment_id, service_id, limit),
                ).fetchall()
            else:
                rows = self._db.execute(
                    """SELECT * FROM developer_deployments
                       WHERE project_id=? AND environment_id=? AND service_id=?
                         AND deployment_id>?
                       ORDER BY deployment_id ASC LIMIT ?""",
                    (project_id, environment_id, service_id, after_id, limit),
                ).fetchall()
        return tuple(dict(row) for row in rows)

    def close(self) -> None:
        with self._lock:
            self._db.close()
