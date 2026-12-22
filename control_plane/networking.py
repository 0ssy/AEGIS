"""Provider-neutral project overlay networking contracts and Docker Swarm adapter."""
from __future__ import annotations

import hashlib
import shutil
import subprocess
from typing import Any, Callable, Mapping, Protocol

class OverlayNetworkError(RuntimeError):
    """Raised when a project overlay cannot be safely provisioned."""


class OverlayNetworkProvider(Protocol):
    def ensure_project_network(self, scope: str) -> str:
        """Return the shared network name for a project scope."""


class DockerSwarmOverlayNetworkProvider:
    """Create encrypted, internal, attachable project overlays in Docker Swarm.

    Swarm cluster formation and node enrollment are operator-controlled. This
    adapter refuses to create a local bridge fallback when Swarm is unavailable.
    """

    def __init__(
        self,
        executable: str = "docker",
        *,
        timeout_seconds: float = 30.0,
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    ):
        resolved = shutil.which(executable) if "/" not in executable else executable
        if not resolved:
            raise OverlayNetworkError(f"OCI runtime executable not found: {executable}")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if not callable(runner):
            raise ValueError("runner must be callable")
        self.executable = resolved
        self.timeout_seconds = timeout_seconds
        self.runner = runner

    @staticmethod
    def network_name(scope: str) -> str:
        if not isinstance(scope, str) or not scope.strip() or len(scope) > 256:
            raise ValueError("scope must be a bounded non-empty string")
        digest = hashlib.sha256(scope.encode("utf-8")).hexdigest()[:24]
        return f"aegis-overlay-{digest}"

    def _run(self, args: list[str]):
        try:
            return self.runner(
                [self.executable, *args],
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise OverlayNetworkError(f"OCI networking command failed: {exc}") from exc

    def _inspect(self, name: str) -> Mapping[str, Any] | None:
        result = self._run(["network", "inspect", name])
        if result.returncode:
            message = (result.stderr or "").lower()
            if "not found" in message or "no such network" in message:
                return None
            raise OverlayNetworkError(
                (result.stderr or "overlay network inspection failed")[:2000]
            )
        try:
            import json
            values = json.loads(result.stdout)
            if not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], dict):
                raise ValueError("unexpected network inspect shape")
            return values[0]
        except (TypeError, ValueError) as exc:
            raise OverlayNetworkError("Malformed overlay network inspect response") from exc

    @staticmethod
    def _validate_network(network: Mapping[str, Any], scope: str) -> None:
        labels = network.get("Labels") or {}
        options = network.get("Options") or {}
        if (
            network.get("Driver") != "overlay"
            or network.get("Internal") is not True
            or network.get("Attachable") is not True
            or labels.get("io.aegis.managed") != "true"
            or labels.get("io.aegis.scope") != scope
            or str(options.get("encrypted", "")).lower() != "true"
        ):
            raise OverlayNetworkError(
                "Existing project network does not satisfy AEGIS overlay isolation policy"
            )

    def ensure_project_network(self, scope: str) -> str:
        name = self.network_name(scope)
        state = self._run(["info", "--format", "{{.Swarm.LocalNodeState}}"])
        if state.returncode or state.stdout.strip().lower() != "active":
            raise OverlayNetworkError(
                "Docker Swarm must be active before an AEGIS overlay network can be used"
            )
        network = self._inspect(name)
        if network is None:
            created = self._run([
                "network", "create",
                "--driver", "overlay",
                "--attachable",
                "--internal",
                "--opt", "encrypted=true",
                "--label", "io.aegis.managed=true",
                "--label", f"io.aegis.scope={scope}",
                name,
            ])
            # A concurrent deployment may have created the same deterministic
            # network. Inspect after either success or failure and validate it.
            network = self._inspect(name)
            if network is None:
                raise OverlayNetworkError(
                    (created.stderr or "AEGIS overlay network creation failed")[:2000]
                )
        self._validate_network(network, scope)
        return name
