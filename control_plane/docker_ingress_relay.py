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

    @staticmethod
    def _result_detail(result, fallback: str) -> str:
        return (result.stderr or result.stdout or fallback)[:2000]

    @staticmethod
    def _is_not_found(result) -> bool:
        detail = ((result.stderr or "") + " " + (result.stdout or "")).lower()
        return "no such object" in detail or "no such container" in detail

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
    def _legacy_name(
        node_id: str, scope: str, workload_id: str, generation: int, container_port: int,
    ) -> str:
        identity = f"{node_id}|{scope}|{workload_id}|{generation}|{container_port}".encode()
        return "aegis-ingress-" + hashlib.sha256(identity).hexdigest()[:24]

    @staticmethod
    def _name(
        node_id: str, scope: str, workload_id: str, generation: int,
        port: Mapping[str, Any],
    ) -> str:
        identity = json.dumps(
            [
                node_id, scope, workload_id, generation,
                port["host_ip"], port["host_port"], port["protocol"],
                port["container_port"],
            ],
            ensure_ascii=True, separators=(",", ":"),
        ).encode()
        return "aegis-ingress-" + hashlib.sha256(identity).hexdigest()[:24]

    @staticmethod
    def _expected_labels(
        node_id: str, scope: str, workload_id: str, generation: int,
        port: Mapping[str, Any],
    ) -> dict[str, str]:
        return {
            "io.aegis.managed": "true", "io.aegis.node": node_id,
            "io.aegis.scope": scope, "io.aegis.workload": workload_id,
            "io.aegis.generation": str(generation),
            "io.aegis.component": "ingress-relay",
            "io.aegis.container-port": str(port["container_port"]),
        }

    @staticmethod
    def _owned(item: Mapping[str, Any], expected: Mapping[str, str]) -> bool:
        labels = ((item.get("Config") or {}).get("Labels") or {})
        return all(labels.get(key) == value for key, value in expected.items())

    @staticmethod
    def _binding_and_command_match(
        item: Mapping[str, Any], workload_id: str, port: Mapping[str, Any],
    ) -> bool:
        bindings = ((item.get("HostConfig") or {}).get("PortBindings") or {})
        expected_binding = [{
            "HostIp": port["host_ip"], "HostPort": str(port["host_port"]),
        }]
        expected_bindings = {
            f"{port['container_port']}/tcp": expected_binding,
        }
        command = ((item.get("Config") or {}).get("Cmd") or [])
        expected_command = [
            "--target-host", workload_id,
            "--target-port", str(port["container_port"]),
            "--listen-port", str(port["container_port"]),
        ]
        return bindings == expected_bindings and command == expected_command

    def _validate_existing(
        self, item: Mapping[str, Any], expected: Mapping[str, str],
        image_id: str, workload_id: str, port: Mapping[str, Any], *,
        ownership_message: str = "relay container name belongs to a different resource",
    ) -> None:
        if not self._owned(item, expected):
            raise RuntimeExecutionError(ownership_message)
        if item.get("Image") != image_id:
            raise RuntimeExecutionError("existing ingress relay uses a different image")
        if not self._binding_and_command_match(item, workload_id, port):
            raise RuntimeExecutionError(
                "existing ingress relay has different port settings; deploy a new workload generation"
            )

    def _inspect_container(self, name: str) -> Optional[dict[str, Any]]:
        inspected = self._run(["container", "inspect", name], check=False)
        if inspected.returncode:
            if self._is_not_found(inspected):
                return None
            raise RuntimeExecutionError(
                self._result_detail(inspected, "container inspect failed")
            )
        try:
            rows = json.loads(inspected.stdout)
            if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], Mapping):
                raise ValueError
            return dict(rows[0])
        except (ValueError, TypeError) as exc:
            raise RuntimeExecutionError("Malformed ingress relay inspection") from exc

    @staticmethod
    def validate_workload_ports(ports: list[dict[str, Any]]) -> None:
        for port in ports:
            protocol = port.get("protocol", "tcp") if isinstance(port, Mapping) else None
            if protocol != "tcp":
                container_port = port.get("container_port") if isinstance(port, Mapping) else None
                host_port = port.get("host_port") if isinstance(port, Mapping) else None
                raise RuntimeExecutionError(
                    "Docker ingress relay supports TCP port mappings only; "
                    f"unsupported protocol {protocol!r} for host port {host_port!r} "
                    f"to container port {container_port!r}. Remove the mapping or use TCP."
                )

    def _rollback(self, prepared: list[dict[str, Any]], project_network: str) -> list[str]:
        errors = []
        for entry in reversed(prepared):
            name = entry["name"]
            if entry["created"]:
                try:
                    result = self._run(["rm", "-f", name], check=False)
                    if result.returncode and not self._is_not_found(result):
                        errors.append(
                            f"remove {name}: {self._result_detail(result, 'removal failed')}"
                        )
                except Exception as exc:
                    errors.append(f"remove {name}: {exc}")
                continue
            if entry["started"]:
                try:
                    result = self._run(["stop", "--time", "5", name], check=False)
                    if result.returncode and not self._is_not_found(result):
                        errors.append(
                            f"stop {name}: {self._result_detail(result, 'stop failed')}"
                        )
                except Exception as exc:
                    errors.append(f"stop {name}: {exc}")
            if entry["connected"]:
                try:
                    result = self._run(["network", "disconnect", project_network, name], check=False)
                    if result.returncode and not self._is_not_found(result):
                        errors.append(
                            f"disconnect {name}: {self._result_detail(result, 'disconnect failed')}"
                        )
                except Exception as exc:
                    errors.append(f"disconnect {name}: {exc}")
        return errors

    def ensure_workload_relays(
        self, node_id: str, scope: str, workload_id: str, generation: int,
        project_network: str, ports: list[dict[str, Any]],
    ) -> None:
        if not ports:
            return
        self.validate_workload_ports(ports)
        image_id = self.ensure_image()
        prepared: list[dict[str, Any]] = []
        try:
            for port in ports:
                name = self._name(node_id, scope, workload_id, generation, port)
                expected = self._expected_labels(
                    node_id, scope, workload_id, generation, port
                )
                item = self._inspect_container(name)
                active_name = name
                if item is not None:
                    self._validate_existing(item, expected, image_id, workload_id, port)
                else:
                    legacy_name = self._legacy_name(
                        node_id, scope, workload_id, generation, port["container_port"]
                    )
                    if legacy_name != name:
                        legacy = self._inspect_container(legacy_name)
                        if legacy is not None:
                            if not self._owned(legacy, expected):
                                raise RuntimeExecutionError(
                                    "legacy ingress relay name belongs to a different resource"
                                )
                            if legacy.get("Image") != image_id:
                                if self._binding_and_command_match(legacy, workload_id, port):
                                    raise RuntimeExecutionError(
                                        "existing ingress relay uses a different image"
                                    )
                            elif self._binding_and_command_match(legacy, workload_id, port):
                                item = legacy
                                active_name = legacy_name
                entry = {
                    "name": active_name, "expected": expected, "port": port,
                    "item": item, "created": False, "connected": False,
                    "started": False,
                }
                if item is None:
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
                    entry["created"] = True
                    prepared.append(entry)
                    created = self._inspect_container(name)
                    if created is None or not self._owned(created, expected):
                        # Never remove a container whose ownership we could not
                        # verify, even if it appeared during our create call.
                        entry["created"] = False
                        raise RuntimeExecutionError(
                            "created ingress relay failed ownership verification"
                        )
                    self._validate_existing(created, expected, image_id, workload_id, port)
                    entry["item"] = created
                else:
                    prepared.append(entry)

            for entry in prepared:
                name = entry["name"]
                expected = entry["expected"]
                port = entry["port"]
                item = entry["item"]
                networks = ((item.get("NetworkSettings") or {}).get("Networks") or {})
                if project_network not in networks:
                    self._run(["network", "connect", project_network, name])
                    entry["connected"] = True
                state = item.get("State") or {}
                if not state.get("Running"):
                    self._run(["start", name])
                    entry["started"] = True
                current = self._inspect_container(name)
                if (
                    current is None or not self._owned(current, expected)
                    or not (current.get("State") or {}).get("Running")
                ):
                    raise RuntimeExecutionError("ingress relay did not remain running after start")
                if (
                    current.get("Image") != image_id
                    or not self._binding_and_command_match(current, workload_id, port)
                ):
                    raise RuntimeExecutionError(
                        "ingress relay changed identity or port settings after start"
                    )
        except Exception as exc:
            cleanup_errors = self._rollback(prepared, project_network)
            if cleanup_errors:
                raise RuntimeExecutionError(
                    f"{exc}; relay rollback cleanup failed: {'; '.join(cleanup_errors)}"
                ) from exc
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
            raise RuntimeExecutionError(
                self._result_detail(result, "could not list workload relays")
            )
        names = [line.strip() for line in result.stdout.splitlines() if line.strip()]
        if not names:
            return
        inspected = self._run(["container", "inspect", *names], check=False)
        if inspected.returncode:
            raise RuntimeExecutionError(
                self._result_detail(inspected, "could not inspect workload relays")
            )
        try:
            items = json.loads(inspected.stdout)
            if not isinstance(items, list) or any(
                not isinstance(item, Mapping) for item in items
            ):
                raise ValueError
        except (ValueError, TypeError) as exc:
            raise RuntimeExecutionError("Malformed managed relay listing") from exc
        expected = {
            "io.aegis.managed": "true", "io.aegis.node": node_id,
            "io.aegis.workload": workload_id,
            "io.aegis.generation": str(generation), "io.aegis.component": "ingress-relay",
        }
        if scope is not None:
            expected["io.aegis.scope"] = scope
        for item in items:
            if not self._owned(item, expected):
                raise RuntimeExecutionError("refusing to remove a relay not owned by this workload")
            if scope is None:
                labels = ((item.get("Config") or {}).get("Labels") or {})
                if labels.get("io.aegis.scope") is not None:
                    raise RuntimeExecutionError(
                        "refusing to remove a scoped relay without a scope"
                    )
        errors = []
        for item in items:
            name = str(item.get("Name") or "").lstrip("/")
            if not name:
                errors.append("malformed relay identity")
                continue
            try:
                removed = self._run(["rm", "-f", name], check=False)
                if removed.returncode and not self._is_not_found(removed):
                    errors.append(
                        f"remove {name}: {self._result_detail(removed, 'removal failed')}"
                    )
            except Exception as exc:
                errors.append(f"remove {name}: {exc}")
        if errors:
            raise RuntimeExecutionError(
                "failed to remove ingress relays: " + "; ".join(errors)
            )
