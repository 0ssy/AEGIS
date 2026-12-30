"""Docker adapter for one fail-closed egress proxy per internal project overlay."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import shutil
import subprocess
from typing import Callable

from .egress_proxy import ProjectEgressPolicy, EgressPolicyError


class EgressProxyProvisionError(RuntimeError):
    """The isolated project egress proxy could not be provisioned safely."""


class DockerEgressProxyProvider:
    """Attach a restricted proxy to an internal overlay and the outbound bridge.

    Workloads remain on the internal overlay, so they cannot route directly to
    the internet. Only the proxy container receives a second bridge interface;
    its server enforces project DNS/port allowlists and rejects non-public IPs.
    """

    def __init__(
        self, overlay_network_provider, *,
        image: str,
        expected_image_id: str,
        executable: str = "docker",
        timeout_seconds: float = 30.0,
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    ):
        resolved = shutil.which(executable) if "/" not in executable else executable
        if not resolved:
            raise EgressProxyProvisionError(f"Docker executable not found: {executable}")
        if not isinstance(image, str) or not image.strip():
            raise ValueError("egress proxy image is required")
        if (
            not isinstance(expected_image_id, str)
            or not expected_image_id.startswith("sha256:")
            or len(expected_image_id) != 71
            or any(ch not in "0123456789abcdef" for ch in expected_image_id[7:])
        ):
            raise ValueError("expected_image_id must be an immutable sha256 image ID")
        if not callable(runner) or timeout_seconds <= 0:
            raise ValueError("runner and positive timeout are required")
        if not callable(getattr(overlay_network_provider, "ensure_project_network", None)):
            raise ValueError("overlay_network_provider must ensure project networks")
        if not callable(getattr(overlay_network_provider, "network_name", None)):
            raise ValueError("overlay_network_provider must expose network_name(scope)")
        self.overlay_network_provider = overlay_network_provider
        self.image = image
        self.expected_image_id = expected_image_id
        self.executable = resolved
        self.timeout_seconds = timeout_seconds
        self.runner = runner

    def _run(self, args: list[str]):
        try:
            return self.runner(
                [self.executable, *args],
                capture_output=True, text=True,
                timeout=self.timeout_seconds, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise EgressProxyProvisionError(f"Docker egress-proxy command failed: {exc}") from exc

    @staticmethod
    def _json_object(stdout: str, label: str) -> dict:
        try:
            value = json.loads(stdout)
            if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
                raise ValueError("unexpected inspect response")
            return value[0]
        except (TypeError, ValueError) as exc:
            raise EgressProxyProvisionError(f"malformed Docker {label} inspection response") from exc

    def _inspect_container(self, name: str):
        result = self._run(["container", "inspect", name])
        if result.returncode:
            message = ((result.stderr or "") + " " + (result.stdout or "")).lower()
            if (
                "no such object" in message
                or "no such container" in message
                or "not found" in message
            ):
                return None
            raise EgressProxyProvisionError(
                (result.stderr or "Docker container inspection failed")[:2000]
            )
        return self._json_object(result.stdout, "container")

    def ensure_project_proxy(self, scope: str, policy: ProjectEgressPolicy) -> str:
        if not isinstance(policy, ProjectEgressPolicy) or policy.scope != scope:
            raise ValueError("egress policy must belong to the requested project scope")
        network_name = self.overlay_network_provider.ensure_project_network(scope)
        network_result = self._run(["network", "inspect", network_name])
        if network_result.returncode:
            raise EgressProxyProvisionError("project overlay could not be inspected")
        network = self._json_object(network_result.stdout, "network")
        labels = network.get("Labels") or {}
        if (
            network.get("Driver") != "overlay"
            or network.get("Internal") is not True
            or network.get("Attachable") is not True
            or labels.get("io.aegis.managed") != "true"
            or labels.get("io.aegis.scope") != scope
        ):
            raise EgressProxyProvisionError(
                "egress proxy requires an AEGIS-owned internal attachable project overlay"
            )
        subnets = (network.get("IPAM") or {}).get("Config") or []
        subnet = next(
            (item.get("Subnet") for item in subnets
             if isinstance(item, dict) and isinstance(item.get("Subnet"), str)
             and ipaddress.ip_network(item["Subnet"], strict=False).version == 4),
            None,
        )
        if subnet is None:
            raise EgressProxyProvisionError("project overlay has no IPv4 client subnet")
        subnet = str(ipaddress.ip_network(subnet, strict=False))

        image_result = self._run(["image", "inspect", self.image])
        if image_result.returncode:
            raise EgressProxyProvisionError(
                "the pinned AEGIS egress-proxy image is not present locally"
            )
        image_record = self._json_object(image_result.stdout, "image")
        if image_record.get("Id") != self.expected_image_id:
            raise EgressProxyProvisionError("local egress-proxy image ID does not match the pinned digest")

        digest = hashlib.sha256(
            json.dumps(policy.to_config(), sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        suffix = hashlib.sha256(scope.encode("utf-8")).hexdigest()[:20]
        name = f"aegis-egress-{suffix}"
        existing = self._inspect_container(name)
        if existing is not None:
            old_labels = (existing.get("Config") or {}).get("Labels") or {}
            if (
                old_labels.get("io.aegis.managed") != "true"
                or old_labels.get("io.aegis.scope") != scope
                or old_labels.get("io.aegis.component") != "egress-proxy"
            ):
                raise EgressProxyProvisionError(
                    "refusing to replace a container not owned by this AEGIS project"
                )
            networks = (existing.get("NetworkSettings") or {}).get("Networks") or {}
            running = bool((existing.get("State") or {}).get("Running"))
            if old_labels.get("io.aegis.policy-sha256") != digest:
                raise EgressProxyProvisionError(
                    "project egress policy already exists with different rules; "
                    "stop all project workloads and replace the project proxy explicitly"
                )
            if (
                existing.get("Image") == self.expected_image_id
                and network_name in networks
                and running
            ):
                if "bridge" not in networks:
                    connected = self._run(["network", "connect", "bridge", name])
                    if connected.returncode:
                        raise EgressProxyProvisionError("could not attach proxy to outbound bridge")
                return "http://aegis-egress-proxy:3128"
            removed = self._run(["container", "rm", "--force", name])
            if removed.returncode:
                raise EgressProxyProvisionError("could not replace stale managed egress proxy")

        policy_json = json.dumps(
            {"scope": scope, **policy.to_config()},
            sort_keys=True, separators=(",", ":"),
        )
        created = self._run([
            "run", "--detach", "--name", name,
            "--network", network_name,
            "--network-alias", "aegis-egress-proxy",
            "--restart", "unless-stopped",
            "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--pids-limit=64", "--memory=128m", "--cpus=0.5",
            "--label", "io.aegis.managed=true",
            "--label", f"io.aegis.scope={scope}",
            "--label", "io.aegis.component=egress-proxy",
            "--label", f"io.aegis.policy-sha256={digest}",
            "--env", f"AEGIS_EGRESS_POLICY_JSON={policy_json}",
            "--env", f"AEGIS_EGRESS_CLIENT_CIDRS={subnet}",
            "--env", "AEGIS_EGRESS_PORT=3128",
            "--env", "AEGIS_EGRESS_MAX_CONNECTIONS=48",
            self.expected_image_id,
        ])
        if created.returncode:
            raise EgressProxyProvisionError(
                (created.stderr or "egress proxy container creation failed")[:2000]
            )
        connected = self._run(["network", "connect", "bridge", name])
        if connected.returncode:
            self._run(["container", "rm", "--force", name])
            raise EgressProxyProvisionError(
                "could not attach egress proxy to outbound bridge; project remains default-deny"
            )
        inspected = self._inspect_container(name)
        if inspected is None:
            raise EgressProxyProvisionError("egress proxy disappeared after creation")
        labels = (inspected.get("Config") or {}).get("Labels") or {}
        networks = (inspected.get("NetworkSettings") or {}).get("Networks") or {}
        if (
            not (inspected.get("State") or {}).get("Running")
            or labels.get("io.aegis.scope") != scope
            or labels.get("io.aegis.policy-sha256") != digest
            or network_name not in networks
            or "bridge" not in networks
        ):
            self._run(["container", "rm", "--force", name])
            raise EgressProxyProvisionError("created egress proxy failed post-creation verification")
        return "http://aegis-egress-proxy:3128"

    def remove_project_proxy(self, scope: str, *, confirm_no_workloads: bool = False) -> bool:
        """Remove only the exact AEGIS-owned proxy after project workloads are drained."""
        if not isinstance(scope, str) or not scope.strip() or len(scope) > 256:
            raise ValueError("scope must be a bounded non-empty string")
        if confirm_no_workloads is not True:
            raise ValueError("confirm_no_workloads=True is required to remove a project proxy")
        suffix = hashlib.sha256(scope.encode("utf-8")).hexdigest()[:20]
        name = f"aegis-egress-{suffix}"
        existing = self._inspect_container(name)
        if existing is None:
            return False
        labels = (existing.get("Config") or {}).get("Labels") or {}
        if (
            labels.get("io.aegis.managed") != "true"
            or labels.get("io.aegis.scope") != scope
            or labels.get("io.aegis.component") != "egress-proxy"
        ):
            raise EgressProxyProvisionError(
                "refusing to remove a container not owned by this AEGIS project"
            )
        network_name = self.overlay_network_provider.network_name(scope)
        network_result = self._run(["network", "inspect", network_name])
        if network_result.returncode:
            raise EgressProxyProvisionError("cannot verify project overlay before proxy removal")
        network = self._json_object(network_result.stdout, "network")
        network_labels = network.get("Labels") or {}
        if (
            network.get("Driver") != "overlay"
            or network.get("Internal") is not True
            or network_labels.get("io.aegis.managed") != "true"
            or network_labels.get("io.aegis.scope") != scope
        ):
            raise EgressProxyProvisionError("refusing proxy removal against a foreign project overlay")
        endpoints = network.get("Containers") or {}
        if not isinstance(endpoints, dict):
            raise EgressProxyProvisionError("project overlay endpoint inspection is malformed")
        container_id = existing.get("Id")
        # Swarm creates a network-owned load-balancer endpoint alongside real
        # containers; it is not a workload and disappears with the network.
        swarm_lb_name = f"{network_name}-endpoint"
        other_endpoints = [
            endpoint_id for endpoint_id, endpoint in endpoints.items()
            if endpoint_id != container_id
            and (not isinstance(endpoint, dict) or endpoint.get("Name") != name)
            and not (
                endpoint_id == f"lb-{network_name}"
                and isinstance(endpoint, dict)
                and endpoint.get("Name") == swarm_lb_name
            )
        ]
        if other_endpoints:
            raise EgressProxyProvisionError(
                "project overlay still has workload endpoints; drain workloads before proxy removal"
            )
        removed = self._run(["container", "rm", "--force", name])
        if removed.returncode:
            if self._inspect_container(name) is None:
                return True
            raise EgressProxyProvisionError(
                (removed.stderr or "project egress proxy removal failed")[:2000]
            )
        if self._inspect_container(name) is not None:
            raise EgressProxyProvisionError("project egress proxy still exists after removal")
        return True
