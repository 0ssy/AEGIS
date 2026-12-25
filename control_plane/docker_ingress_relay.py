"""Managed Docker sidecars that expose only fixed workload TCP ports."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
from typing import Any, Callable, Mapping, Optional

from .node_agent import RuntimeExecutionError


class DockerIngressRelayProvider:
    IMAGE = "aegis-ingress-relay:1"

    def __init__(
        self, executable: str, *, context_path: str,
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
        timeout_seconds: float = 60.0,
    ):
        self.executable = executable
        self.context_path = Path(context_path).resolve()
        self.runner = runner
        self.timeout_seconds = timeout_seconds

    def _run(self, args: list[str], *, check: bool = True):
        try:
            result = self.runner(
                [self.executable, *args], capture_output=True, text=True,
                timeout=self.timeout_seconds, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeExecutionError(f"Docker ingress relay command failed: {exc}") from exc
        if check and result.returncode:
            raise RuntimeExecutionError(
                (result.stderr or result.stdout or "Docker ingress relay command failed")[:2000]
            )
        return result

    def _inspect_image(self) -> Optional[dict[str, Any]]:
        result = self._run(["image", "inspect", self.IMAGE], check=False)
        if result.returncode:
            return None
        try:
            rows = json.loads(result.stdout)
            if not isinstance(rows, list) or len(rows) != 1:
                raise ValueError
            return rows[0]
        except (ValueError, TypeError) as exc:
            raise RuntimeExecutionError("Malformed ingress relay image inspection") from exc

    def ensure_image(self) -> str:
        image = self._inspect_image()
        if image is None:
            dockerfile = self.context_path / "Dockerfile"
            if not dockerfile.is_file() or not (self.context_path / "relay.py").is_file():
                raise RuntimeExecutionError("AEGIS ingress relay build files are missing")
            self._run([
                "build", "--pull=false", "--tag", self.IMAGE,
                "--file", str(dockerfile), str(self.context_path),
            ])
            image = self._inspect_image()
        if image is None:
            raise RuntimeExecutionError("AEGIS ingress relay image was not created")
        labels = (image.get("Config") or {}).get("Labels") or {}
        if (
            labels.get("io.aegis.managed") != "true"
            or labels.get("io.aegis.component") != "ingress-relay-image"
            or labels.get("io.aegis.image-version") != "1"
        ):
            raise RuntimeExecutionError("ingress relay image tag is occupied by an unowned image")
        image_id = image.get("Id")
        if not isinstance(image_id, str) or not image_id.startswith("sha256:"):
            raise RuntimeExecutionError("ingress relay image has no immutable image ID")
        return image_id

    @staticmethod
    def _name(node_id: str, scope: str, workload_id: str, generation: int, container_port: int) -> str:
        identity = f"{node_id}|{scope}|{workload_id}|{generation}|{container_port}".encode()
        return "aegis-ingress-" + hashlib.sha256(identity).hexdigest()[:24]

    @staticmethod
    def _owned(item: Mapping[str, Any], expected: Mapping[str, str]) -> bool:
        labels = ((item.get("Config") or {}).get("Labels") or {})
        return all(labels.get(key) == value for key, value in expected.items())

    def ensure_workload_relays(
        self, node_id: str, scope: str, workload_id: str, generation: int,
        project_network: str, ports: list[dict[str, Any]],
    ) -> None:
        if not ports:
            return
        if any(port["protocol"] != "tcp" for port in ports):
            raise RuntimeExecutionError("local ingress relay currently supports TCP ports only")
        image_id = self.ensure_image()
        for port in ports:
            name = self._name(node_id, scope, workload_id, generation, port["container_port"])
            expected = {
                "io.aegis.managed": "true", "io.aegis.node": node_id,
                "io.aegis.scope": scope, "io.aegis.workload": workload_id,
                "io.aegis.generation": str(generation),
                "io.aegis.component": "ingress-relay",
                "io.aegis.container-port": str(port["container_port"]),
            }
            inspected = self._run(["container", "inspect", name], check=False)
            item = None
            if not inspected.returncode:
                try:
                    rows = json.loads(inspected.stdout)
                    item = rows[0] if isinstance(rows, list) and len(rows) == 1 else None
                except (ValueError, TypeError):
                    raise RuntimeExecutionError("Malformed ingress relay inspection")
                if item is None or not self._owned(item, expected):
                    raise RuntimeExecutionError("relay container name belongs to a different resource")
                if item.get("Image") != image_id:
                    raise RuntimeExecutionError("existing ingress relay uses a different image")
                published = (((item.get("HostConfig") or {}).get("PortBindings") or {}).get(
                    f"{port['container_port']}/tcp"
                ) or [])
                expected_binding = [{
                    "HostIp": port["host_ip"], "HostPort": str(port["host_port"]),
                }]
                command = ((item.get("Config") or {}).get("Cmd") or [])
                expected_command = [
                    "--target-host", workload_id,
                    "--target-port", str(port["container_port"]),
                    "--listen-port", str(port["container_port"]),
                ]
                if published != expected_binding or command != expected_command:
                    raise RuntimeExecutionError(
                        "existing ingress relay has different port settings; deploy a new workload generation"
                    )
            else:
                args = [
                    "create", "--name", name, "--pull=never", "--network", "bridge",
                    "--publish", f"{port['host_ip']}:{port['host_port']}:{port['container_port']}/tcp",
                    "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                    "--pids-limit=64", "--memory=64m", "--cpus=0.250", "--restart=unless-stopped",
                ]
                for key, value in expected.items():
                    args.extend(["--label", f"{key}={value}"])
                args.extend([
                    image_id, "--target-host", workload_id,
                    "--target-port", str(port["container_port"]),
                    "--listen-port", str(port["container_port"]),
                ])
                self._run(args)
                inspected = self._run(["container", "inspect", name])
                try:
                    rows = json.loads(inspected.stdout)
                    item = rows[0] if isinstance(rows, list) and len(rows) == 1 else None
                except (ValueError, TypeError):
                    item = None
                if item is None or not self._owned(item, expected):
                    self._run(["rm", "-f", name], check=False)
                    raise RuntimeExecutionError("created ingress relay failed ownership verification")
            networks = ((item.get("NetworkSettings") or {}).get("Networks") or {})
            try:
                if project_network not in networks:
                    self._run(["network", "connect", project_network, name])
                state = item.get("State") or {}
                if not state.get("Running"):
                    self._run(["start", name])
                verified = self._run(["container", "inspect", name])
                rows = json.loads(verified.stdout)
                current = rows[0] if isinstance(rows, list) and len(rows) == 1 else None
                if (
                    current is None or not self._owned(current, expected)
                    or not (current.get("State") or {}).get("Running")
                ):
                    raise RuntimeExecutionError("ingress relay did not remain running after start")
            except Exception:
                self._run(["rm", "-f", name], check=False)
                raise

    def remove_workload_relays(
        self, node_id: str, scope: Optional[str], workload_id: str, generation: int,
    ) -> None:
        args = [
            "container", "ls", "--all", "--quiet",
            "--filter", "label=io.aegis.managed=true",
            "--filter", "label=io.aegis.component=ingress-relay",
            "--filter", f"label=io.aegis.node={node_id}",
            "--filter", f"label=io.aegis.workload={workload_id}",
            "--filter", f"label=io.aegis.generation={generation}",
        ]
        if scope is not None:
            args.extend(["--filter", f"label=io.aegis.scope={scope}"])
        result = self._run(args, check=False)
        if result.returncode:
            raise RuntimeExecutionError((result.stderr or "could not list workload relays")[:2000])
        names = [line.strip() for line in result.stdout.splitlines() if line.strip()]
        if not names:
            return
        inspected = self._run(["container", "inspect", *names])
        try:
            items = json.loads(inspected.stdout)
        except (ValueError, TypeError) as exc:
            raise RuntimeExecutionError("Malformed managed relay listing") from exc
        for item in items:
            expected = {
                "io.aegis.managed": "true", "io.aegis.node": node_id,
                "io.aegis.workload": workload_id,
                "io.aegis.generation": str(generation), "io.aegis.component": "ingress-relay",
            }
            if scope is not None:
                expected["io.aegis.scope"] = scope
            if not self._owned(item, expected):
                raise RuntimeExecutionError("refusing to remove a relay not owned by this workload")
            self._run(["rm", "-f", item.get("Name", "").lstrip("/")])
