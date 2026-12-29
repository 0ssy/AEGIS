"""Managed L7 ingress routes with durable state and atomic provider reloads."""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
import threading
from typing import Callable, Optional


class IngressError(RuntimeError):
    """Ingress configuration or provider operation failed."""


class IngressConflictError(IngressError):
    """An ingress route changed concurrently."""


_HOSTNAME = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


@dataclass(frozen=True)
class IngressRoute:
    scope: str
    workload_id: str
    hostname: str
    target_node_id: str
    target_generation: int
    upstream_host: str
    upstream_port: int
    tls_mode: str = "automatic"
    certificate_file: Optional[str] = None
    private_key_file: Optional[str] = None
    health_path: str = "/healthz"
    enabled: bool = True
    rollout_id: Optional[str] = None
    version: int = 0
    updated_at: str = ""

    def __post_init__(self):
        if not isinstance(self.scope, str) or not self.scope.strip() or len(self.scope) > 256:
            raise ValueError("ingress scope must be a bounded non-empty string")
        if not isinstance(self.workload_id, str) or not _IDENTIFIER.fullmatch(self.workload_id):
            raise ValueError("ingress workload_id is invalid")
        if not isinstance(self.hostname, str) or not _HOSTNAME.fullmatch(self.hostname.lower()):
            raise ValueError("ingress hostname must be a fully-qualified DNS hostname")
        if not isinstance(self.target_node_id, str) or not self.target_node_id.strip():
            raise ValueError("ingress target_node_id is required")
        if (
            not isinstance(self.target_generation, int)
            or isinstance(self.target_generation, bool)
            or self.target_generation < 1
        ):
            raise ValueError("ingress target_generation must be a positive integer")
        if not isinstance(self.upstream_host, str) or not self.upstream_host.strip():
            raise ValueError("ingress upstream_host is required")
        host = self.upstream_host.strip("[]")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not re.fullmatch(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", host):
                raise ValueError("ingress upstream_host must be an IP address or DNS hostname")
        if (
            not isinstance(self.upstream_port, int)
            or isinstance(self.upstream_port, bool)
            or not 1 <= self.upstream_port <= 65535
        ):
            raise ValueError("ingress upstream_port must be between 1 and 65535")
        if self.tls_mode not in {"automatic", "provided"}:
            raise ValueError("tls_mode must be automatic or provided")
        if self.tls_mode == "automatic":
            if self.certificate_file is not None or self.private_key_file is not None:
                raise ValueError("automatic TLS cannot be combined with explicit certificate files")
        else:
            if not self.certificate_file or not self.private_key_file:
                raise ValueError("provided TLS requires both certificate_file and private_key_file")
            for value, label in (
                (self.certificate_file, "certificate"),
                (self.private_key_file, "private key"),
            ):
                path = Path(value).expanduser()
                if path.is_symlink() or not path.is_file():
                    raise ValueError(f"TLS {label} must be an existing regular file, not a symlink")
                if not path.is_absolute():
                    raise ValueError(f"TLS {label} path must be absolute")
            if os.name != "nt" and (Path(self.private_key_file).stat().st_mode & 0o077):
                raise ValueError("TLS private key permissions must be owner-only")
        if (
            not isinstance(self.health_path, str)
            or not self.health_path.startswith("/")
            or any(char in self.health_path for char in ('"', "\\", "\r", "\n", "\x00", "{", "}"))
        ):
            raise ValueError("health_path must be a safe absolute URL path")
        if not isinstance(self.enabled, bool):
            raise ValueError("enabled must be a boolean")
        if self.rollout_id is not None and (
            not isinstance(self.rollout_id, str) or not _IDENTIFIER.fullmatch(self.rollout_id)
        ):
            raise ValueError("rollout_id is invalid")


class IngressRouteStore:
    """SQLite route registry with compare-and-swap updates and an audit log."""

    def __init__(self, path: str = ":memory:", *, timeout_seconds: float = 5.0):
        if not isinstance(path, str) or not path.strip() or timeout_seconds <= 0:
            raise ValueError("path and positive timeout are required")
        self._lock = threading.RLock()
        self.connection = sqlite3.connect(
            path, timeout=timeout_seconds, isolation_level=None,
            check_same_thread=False,
        )
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA busy_timeout=5000")
        if path != ":memory:":
            self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS ingress_route (
                scope TEXT NOT NULL,
                workload_id TEXT NOT NULL,
                hostname TEXT NOT NULL UNIQUE,
                target_node_id TEXT NOT NULL,
                target_generation INTEGER NOT NULL,
                upstream_host TEXT NOT NULL,
                upstream_port INTEGER NOT NULL,
                tls_mode TEXT NOT NULL,
                certificate_file TEXT,
                private_key_file TEXT,
                health_path TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                rollout_id TEXT,
                version INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY(scope, workload_id)
            );
            CREATE TABLE IF NOT EXISTS ingress_route_event (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                scope TEXT NOT NULL,
                workload_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                occurred_at TEXT NOT NULL,
                detail TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_ingress_events
                ON ingress_route_event(scope,workload_id,event_id);
            """
        )

    def close(self):
        with self._lock:
            self.connection.close()

    @staticmethod
    def _route(row: sqlite3.Row) -> IngressRoute:
        return IngressRoute(
            scope=row["scope"], workload_id=row["workload_id"],
            hostname=row["hostname"], target_node_id=row["target_node_id"],
            target_generation=int(row["target_generation"]),
            upstream_host=row["upstream_host"], upstream_port=int(row["upstream_port"]),
            tls_mode=row["tls_mode"], certificate_file=row["certificate_file"],
            private_key_file=row["private_key_file"], health_path=row["health_path"],
            enabled=bool(row["enabled"]), rollout_id=row["rollout_id"],
            version=int(row["version"]), updated_at=row["updated_at"],
        )

    def get(self, scope: str, workload_id: str) -> IngressRoute:
        with self._lock:
            row = self.connection.execute(
                "SELECT * FROM ingress_route WHERE scope=? AND workload_id=?",
                (scope, workload_id),
            ).fetchone()
        if row is None:
            raise KeyError((scope, workload_id))
        return self._route(row)

    def list(self, *, enabled_only: bool = False) -> tuple[IngressRoute, ...]:
        query = "SELECT * FROM ingress_route"
        if enabled_only:
            query += " WHERE enabled=1"
        query += " ORDER BY hostname"
        with self._lock:
            rows = self.connection.execute(query).fetchall()
        return tuple(self._route(row) for row in rows)

    def put(
        self, route: IngressRoute, *, expected_version: Optional[int] = None,
        detail: str = "route updated", restore_version: Optional[int] = None,
    ) -> IngressRoute:
        if not isinstance(route, IngressRoute):
            raise TypeError("route must be an IngressRoute")
        stamp = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                existing = self.connection.execute(
                    "SELECT version FROM ingress_route WHERE scope=? AND workload_id=?",
                    (route.scope, route.workload_id),
                ).fetchone()
                if existing is None:
                    if expected_version not in (None, 0):
                        raise IngressConflictError("ingress route does not exist at the expected version")
                    if restore_version is not None and (
                        not isinstance(restore_version, int)
                        or isinstance(restore_version, bool)
                        or restore_version < 1
                    ):
                        raise ValueError("restore_version must be a positive integer")
                    version = restore_version or 1
                    self.connection.execute(
                        """INSERT INTO ingress_route VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (
                            route.scope, route.workload_id, route.hostname,
                            route.target_node_id, route.target_generation,
                            route.upstream_host, route.upstream_port, route.tls_mode,
                            route.certificate_file, route.private_key_file,
                            route.health_path, int(route.enabled), route.rollout_id,
                            version, stamp,
                        ),
                    )
                else:
                    current_version = int(existing["version"])
                    if expected_version is None or current_version != expected_version:
                        raise IngressConflictError("ingress route changed concurrently")
                    version = current_version + 1
                    cursor = self.connection.execute(
                        """UPDATE ingress_route SET hostname=?,target_node_id=?,
                           target_generation=?,upstream_host=?,upstream_port=?,
                           tls_mode=?,certificate_file=?,private_key_file=?,
                           health_path=?,enabled=?,rollout_id=?,version=?,updated_at=?
                           WHERE scope=? AND workload_id=? AND version=?""",
                        (
                            route.hostname, route.target_node_id,
                            route.target_generation, route.upstream_host,
                            route.upstream_port, route.tls_mode,
                            route.certificate_file, route.private_key_file,
                            route.health_path, int(route.enabled), route.rollout_id,
                            version, stamp, route.scope, route.workload_id,
                            current_version,
                        ),
                    )
                    if cursor.rowcount != 1:
                        raise IngressConflictError("ingress route changed concurrently")
                self.connection.execute(
                    "INSERT INTO ingress_route_event(scope,workload_id,version,occurred_at,detail) VALUES(?,?,?,?,?)",
                    (route.scope, route.workload_id, version, stamp, detail[:2000]),
                )
                self.connection.execute("COMMIT")
            except Exception:
                self.connection.execute("ROLLBACK")
                raise
            return self.get(route.scope, route.workload_id)

    def delete(self, scope: str, workload_id: str, *, expected_version: int):
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                cursor = self.connection.execute(
                    "DELETE FROM ingress_route WHERE scope=? AND workload_id=? AND version=?",
                    (scope, workload_id, expected_version),
                )
                if cursor.rowcount != 1:
                    raise IngressConflictError("ingress route changed concurrently")
                self.connection.execute("COMMIT")
            except Exception:
                self.connection.execute("ROLLBACK")
                raise

    def events(self, scope: str, workload_id: str) -> tuple[dict, ...]:
        with self._lock:
            rows = self.connection.execute(
                "SELECT version,occurred_at,detail FROM ingress_route_event "
                "WHERE scope=? AND workload_id=? ORDER BY event_id",
                (scope, workload_id),
            ).fetchall()
        return tuple(dict(row) for row in rows)


class CaddyIngressProvider:
    """Render and atomically reload Caddy routes with managed TLS and health checks."""

    def __init__(
        self, config_path: str, *, executable: str = "caddy",
        timeout_seconds: float = 20.0,
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    ):
        if not isinstance(config_path, str) or not config_path.strip():
            raise ValueError("Caddy config_path is required")
        if not callable(runner) or timeout_seconds <= 0:
            raise ValueError("runner and positive timeout are required")
        resolved = shutil.which(executable) if "/" not in executable else executable
        if not resolved:
            raise IngressError(f"Caddy executable not found: {executable}")
        self.config_path = Path(config_path).expanduser().resolve()
        self.executable = resolved
        self.timeout_seconds = timeout_seconds
        self.runner = runner
        self._lock = threading.RLock()

    @staticmethod
    def _upstream(route: IngressRoute) -> str:
        host = route.upstream_host.strip("[]")
        try:
            address = ipaddress.ip_address(host)
            rendered = f"[{address}]" if address.version == 6 else str(address)
        except ValueError:
            rendered = host
        return f"{rendered}:{route.upstream_port}"

    @classmethod
    def render(cls, routes: tuple[IngressRoute, ...]) -> str:
        blocks = []
        seen = set()
        for route in routes:
            if route.hostname in seen:
                raise IngressError("duplicate ingress hostname")
            seen.add(route.hostname)
            lines = [f"{route.hostname} {{"]
            if not route.enabled:
                lines.extend(["    respond 503", "}"])
                blocks.append("\n".join(lines))
                continue
            if route.tls_mode == "provided":
                lines.append(
                    "    tls " + json.dumps(str(Path(route.certificate_file).resolve()))
                    + " " + json.dumps(str(Path(route.private_key_file).resolve()))
                )
            lines.extend([
                "    encode zstd gzip",
                f"    reverse_proxy {cls._upstream(route)} {{",
                f"        health_uri {route.health_path}",
                "        health_interval 5s",
                "        health_timeout 2s",
                "        lb_try_duration 5s",
                "        lb_try_interval 250ms",
                "    }",
                "}",
            ])
            blocks.append("\n".join(lines))
        header = "# AEGIS managed ingress configuration\n"
        if not blocks:
            return header
        return header + "\n" + "\n\n".join(blocks) + "\n"

    def _write_atomic(self, content: str) -> None:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{self.config_path.name}.", suffix=".tmp",
            dir=self.config_path.parent, text=True,
        )
        temporary = Path(temporary_name)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.config_path)
        except Exception:
            temporary.unlink(missing_ok=True)
            raise

    def apply(self, routes: tuple[IngressRoute, ...]) -> None:
        content = self.render(routes)
        with self._lock:
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            previous = (
                self.config_path.read_text(encoding="utf-8")
                if self.config_path.is_file() else None
            )
            try:
                self._write_atomic(content)
                result = self.runner(
                    [
                        self.executable, "reload", "--config", str(self.config_path),
                        "--adapter", "caddyfile",
                    ],
                    capture_output=True, text=True,
                    timeout=self.timeout_seconds, check=False,
                )
                if result.returncode:
                    raise IngressError(
                        (result.stderr or result.stdout or "Caddy reload failed")[:2000]
                    )
            except (OSError, subprocess.TimeoutExpired) as exc:
                if previous is not None:
                    try:
                        self._write_atomic(previous)
                    except OSError:
                        pass
                raise IngressError(f"Caddy configuration reload failed: {exc}") from exc
            except Exception:
                if previous is not None:
                    try:
                        self._write_atomic(previous)
                    except OSError:
                        pass
                raise


class IngressController:
    """Persist route changes and revert the database if provider reload fails."""

    def __init__(
        self, store: IngressRouteStore, provider: CaddyIngressProvider, *,
        endpoint_resolver: Callable[[str, str, int], tuple[str, int]],
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ):
        if not callable(endpoint_resolver) or not callable(clock):
            raise ValueError("endpoint_resolver and clock must be callable")
        self.store = store
        self.provider = provider
        self.endpoint_resolver = endpoint_resolver
        self.clock = clock
        self._lock = threading.RLock()

    def publish(self, route: IngressRoute) -> IngressRoute:
        with self._lock:
            try:
                previous = self.store.get(route.scope, route.workload_id)
            except KeyError:
                previous = None
            updated = self.store.put(
                route,
                expected_version=previous.version if previous else None,
                detail="route published",
            )
            try:
                self.provider.apply(self.store.list())
            except Exception as exc:
                try:
                    if previous is None:
                        self.store.delete(
                            updated.scope, updated.workload_id,
                            expected_version=updated.version,
                        )
                    else:
                        self.store.put(
                            previous, expected_version=updated.version,
                            detail="route publish rolled back",
                        )
                    self.provider.apply(self.store.list())
                except Exception as rollback_exc:
                    raise IngressError(
                        f"route publish failed and rollback failed: {rollback_exc}"
                    ) from exc
                raise IngressError(f"route publish failed: {exc}") from exc
            return updated

    def switch_target(
        self, scope: str, workload_id: str, *,
        target_node_id: str, target_generation: int,
        upstream_host: str, upstream_port: int,
        rollout_id: Optional[str] = None,
    ) -> IngressRoute:
        with self._lock:
            previous = self.store.get(scope, workload_id)
            if (
                previous.target_node_id == target_node_id
                and previous.target_generation == target_generation
                and previous.upstream_host == upstream_host
                and previous.upstream_port == upstream_port
                and (rollout_id is None or previous.rollout_id == rollout_id)
            ):
                return previous
            candidate = replace(
                previous,
                target_node_id=target_node_id,
                target_generation=target_generation,
                upstream_host=upstream_host,
                upstream_port=upstream_port,
                rollout_id=rollout_id,
            )
            updated = self.store.put(
                candidate, expected_version=previous.version,
                detail=f"traffic switched to {target_node_id} generation {target_generation}",
            )
            try:
                self.provider.apply(self.store.list())
            except Exception as exc:
                try:
                    self.store.put(
                        previous, expected_version=updated.version,
                        detail="traffic switch rolled back",
                    )
                    self.provider.apply(self.store.list())
                except Exception as rollback_exc:
                    raise IngressError(
                        f"traffic switch failed and route rollback failed: {rollback_exc}"
                    ) from exc
                raise IngressError(f"traffic switch failed: {exc}") from exc
            return updated

    def delete(self, scope: str, workload_id: str, *, expected_version: int) -> None:
        """Remove a managed route and restore it if the provider reload fails."""
        with self._lock:
            previous = self.store.get(scope, workload_id)
            if previous.version != expected_version:
                raise IngressConflictError("ingress route changed concurrently")
            self.store.delete(scope, workload_id, expected_version=expected_version)
            try:
                self.provider.apply(self.store.list())
            except Exception as exc:
                try:
                    self.store.put(
                        previous, expected_version=0,
                        detail="route deletion rolled back",
                        restore_version=previous.version + 1,
                    )
                    self.provider.apply(self.store.list())
                except Exception as rollback_exc:
                    raise IngressError(
                        f"route deletion failed and rollback failed: {rollback_exc}"
                    ) from exc
                raise IngressError(f"route deletion failed: {exc}") from exc

    def disable(self, scope: str, workload_id: str, *, rollout_id: Optional[str] = None) -> IngressRoute:
        with self._lock:
            previous = self.store.get(scope, workload_id)
            updated = self.store.put(
                replace(previous, enabled=False, rollout_id=rollout_id),
                expected_version=previous.version,
                detail="route disabled",
            )
            try:
                self.provider.apply(self.store.list())
            except Exception as exc:
                try:
                    self.store.put(previous, expected_version=updated.version, detail="route disable rolled back")
                    self.provider.apply(self.store.list())
                except Exception as rollback_exc:
                    raise IngressError(f"route disable failed and rollback failed: {rollback_exc}") from exc
                raise IngressError(f"route disable failed: {exc}") from exc
            return updated

    def switch_rollout_target(self, record, node_id: Optional[str], generation: Optional[int]) -> None:
        if node_id is None or generation is None:
            if record.previous_generation is None:
                try:
                    self.disable(record.scope, record.workload_id, rollout_id=record.rollout_id)
                except KeyError:
                    # A first deployment can fail before an ingress route exists.
                    return
                return
            raise IngressError("rollback target is missing its previous node or generation")
        if node_id == record.target_node_id and generation == record.target_generation:
            instance_id = getattr(record, "target_instance_id", record.workload_id)
        elif node_id == record.previous_node_id and generation == record.previous_generation:
            instance_id = getattr(record, "previous_instance_id", None) or record.workload_id
        else:
            raise IngressError("rollout traffic target does not match a recorded workload instance")
        host, port = self.endpoint_resolver(record.scope, instance_id, generation)
        self.switch_target(
            record.scope, record.workload_id,
            target_node_id=node_id, target_generation=generation,
            upstream_host=host, upstream_port=port,
            rollout_id=record.rollout_id,
        )
