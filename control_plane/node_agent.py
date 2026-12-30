"""Local node-agent command consumer and hardened Docker CLI adapter."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from typing import Any, Callable, Mapping, Optional, Protocol
from .agent_commands import (
    AcknowledgementStatus, AgentCommandAcknowledgement,
    AgentCommandInbox, AgentOperation,
)
from .contracts import Ownership, ResourceRef
from .state import ActualState, ResourceState
from .remote_agent_transport import NodeHeartbeat
from .networking import DockerSwarmOverlayNetworkProvider, OverlayNetworkError
from .image_gc import ManagedImage
from .file_security import secure_private_path

class RuntimeExecutionError(RuntimeError):
    pass

class _StorageCommandCompleted(Exception):
    def __init__(self, detail: str):
        self.detail = detail

class _StorageScopeViolation(PermissionError):
    pass

class WorkloadRuntime(Protocol):
    def start(self, node_id: str, workload_id: str, generation: int, payload: Mapping[str, Any]) -> None: ...
    def stop(self, node_id: str, workload_id: str, generation: int) -> None: ...
    def restart(self, node_id: str, workload_id: str, generation: int) -> None: ...
    def inspect(self, node_id: str, workload_id: str, generation: int) -> Mapping[str, Any]: ...

@dataclass(frozen=True)
class AgentRunResult:
    command_id: str
    status: AcknowledgementStatus
    detail: Optional[str] = None

class DockerCLIAdapter:
    """Executes only digest-pinned local images; never pulls or invokes a shell."""
    DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
    ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
    RESTART = {"never": "no", "on-failure": "on-failure", "always": "always"}

    def __init__(
        self,
        executable: str = "docker",
        *,
        timeout_seconds: float = 30.0,
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
        secret_tmp_dir: Optional[str] = None,
        overlay_network_provider: Any = None,
        volume_provider: Any = None,
        ingress_relay_provider: Any = None,
        readiness_timeout_seconds: float = 120.0,
        readiness_poll_interval_seconds: float = 1.0,
        monotonic: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ):
        resolved = shutil.which(executable) if "/" not in executable else executable
        if not resolved:
            raise RuntimeExecutionError(f"OCI runtime executable not found: {executable}")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        for name, value in (
            ("readiness_timeout_seconds", readiness_timeout_seconds),
            ("readiness_poll_interval_seconds", readiness_poll_interval_seconds),
        ):
            if (
                not isinstance(value, (int, float)) or isinstance(value, bool)
                or not math.isfinite(value) or value <= 0
            ):
                raise ValueError(f"{name} must be finite and positive")
        if not callable(monotonic) or not callable(sleeper):
            raise ValueError("monotonic and sleeper must be callable")
        self.executable, self.timeout_seconds, self.runner = resolved, timeout_seconds, runner
        self.readiness_timeout_seconds = float(readiness_timeout_seconds)
        self.readiness_poll_interval_seconds = float(readiness_poll_interval_seconds)
        self.monotonic = monotonic
        self.sleeper = sleeper
        if secret_tmp_dir is not None:
            if not isinstance(secret_tmp_dir, str) or not secret_tmp_dir.strip():
                raise ValueError("secret_tmp_dir must be a non-empty path")
            os.makedirs(secret_tmp_dir, mode=0o700, exist_ok=True)
            secure_private_path(secret_tmp_dir, directory=True)
        self.secret_tmp_dir = secret_tmp_dir
        self._storage_root_cache: Optional[str] = None
        self.overlay_network_provider = overlay_network_provider or DockerSwarmOverlayNetworkProvider(
            executable=self.executable, timeout_seconds=timeout_seconds, runner=runner
        )
        self.volume_provider = volume_provider
        if ingress_relay_provider is not None and not callable(
            getattr(ingress_relay_provider, "ensure_workload_relays", None)
        ):
            raise ValueError("ingress_relay_provider must expose ensure_workload_relays")
        if ingress_relay_provider is not None and not callable(
            getattr(ingress_relay_provider, "remove_workload_relays", None)
        ):
            raise ValueError("ingress_relay_provider must expose remove_workload_relays")
        self.ingress_relay_provider = ingress_relay_provider

    def storage_root(self) -> str:
        """Return the OCI daemon's storage root for accurate disk admission."""
        if self._storage_root_cache is not None:
            return self._storage_root_cache
        result = self._run(["info", "--format", "{{.DockerRootDir}}"], check=False)
        if result.returncode:
            raise RuntimeExecutionError(
                (result.stderr or "OCI storage root discovery failed")[:2000]
            )
        path = result.stdout.strip()
        if not path:
            raise RuntimeExecutionError("OCI daemon returned an empty storage root")
        self._storage_root_cache = path
        return path

    @staticmethod
    def _name(
        node: str, workload: str, generation: int, scope: Optional[str] = None
    ) -> str:
        # Keep the legacy no-scope identity stable while separating projects
        # that intentionally reuse the same workload ID and generation.
        raw = (
            f"{node}|{workload}|{generation}" if scope is None
            else f"{node}|{scope}|{workload}|{generation}"
        ).encode()
        return "aegis-" + hashlib.sha256(raw).hexdigest()[:24]

    @staticmethod
    def _network_name(node: str, scope: str) -> str:
        raw = f"{node}|{scope}".encode()
        return "aegis-net-" + hashlib.sha256(raw).hexdigest()[:20]

    def _inspect_network(self, name: str):
        result = self._run(["network", "inspect", name], check=False)
        if result.returncode:
            error = (result.stderr or "").lower()
            if "no such network" in error or "not found" in error:
                return None
            raise RuntimeExecutionError((result.stderr or "network inspect failed")[:2000])
        try:
            values = json.loads(result.stdout)
            if not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], dict):
                raise ValueError("unexpected network inspect shape")
            return values[0]
        except (ValueError, TypeError) as exc:
            raise RuntimeExecutionError("Malformed OCI network inspect response") from exc

    def _ensure_project_network(self, node_id: str, scope: str) -> str:
        self._validate_scope(scope)
        name = self._network_name(node_id, scope)
        network = self._inspect_network(name)
        labels = {
            "io.aegis.managed": "true",
            "io.aegis.node": node_id,
            "io.aegis.scope": scope,
        }
        if network is None:
            args = [
                "network", "create", "--driver", "bridge", "--internal",
            ]
            for key, value in labels.items():
                args.extend(["--label", f"{key}={value}"])
            args.append(name)
            created = self._run(args, check=False)
            # Concurrent node-agent workers may race to create the same network.
            network = self._inspect_network(name)
            if network is None:
                detail = created.stderr or created.stdout or "OCI network creation failed"
                raise RuntimeExecutionError(detail[:2000])
        actual_labels = network.get("Labels") or {}
        if (
            network.get("Driver") != "bridge"
            or network.get("Internal") is not True
            or any(actual_labels.get(key) != value for key, value in labels.items())
        ):
            raise RuntimeExecutionError(
                "project network name is occupied by a network outside AEGIS ownership"
            )
        return name

    @staticmethod
    def _validated_port_mappings(config: Mapping[str, Any]) -> list[dict[str, Any]]:
        ports = config.get("ports", [])
        if not isinstance(ports, list) or len(ports) > 32:
            raise ValueError("ports must be a list of at most 32 mappings")
        normalized = []
        used = set()
        for item in ports:
            if not isinstance(item, Mapping) or not set(item).issubset(
                {"container_port", "host_port", "protocol", "host_ip"}
            ) or not {"container_port", "host_port"}.issubset(item):
                raise ValueError("each port mapping requires container_port and host_port")
            for field_name in ("container_port", "host_port"):
                value = item[field_name]
                if (
                    not isinstance(value, int) or isinstance(value, bool)
                    or not 1 <= value <= 65535
                ):
                    raise ValueError(f"{field_name} must be between 1 and 65535")
            protocol = item.get("protocol", "tcp")
            if not isinstance(protocol, str) or protocol not in {"tcp", "udp"}:
                raise ValueError("port protocol must be tcp or udp")
            host_ip = item.get("host_ip", "127.0.0.1")
            if not isinstance(host_ip, str) or host_ip not in {"127.0.0.1", "0.0.0.0"}:
                raise ValueError("port host_ip must be 127.0.0.1 or 0.0.0.0")
            identity = (item["host_port"], protocol)
            if identity in used:
                raise ValueError("duplicate host port/protocol mapping")
            used.add(identity)
            normalized.append({
                "container_port": item["container_port"],
                "host_port": item["host_port"],
                "protocol": protocol,
                "host_ip": host_ip,
            })
        return normalized

    @staticmethod
    def _validated_volume_mounts(config: Mapping[str, Any]) -> list[dict[str, Any]]:
        mounts = config.get("volumes", [])
        if not isinstance(mounts, (list, tuple)) or len(mounts) > 16:
            raise ValueError("volumes must be a list of at most 16 mounts")
        normalized = []
        seen_paths = []
        volume_ids = set()
        for item in mounts:
            if (
                not isinstance(item, Mapping)
                or not {"volume_id", "mount_path"}.issubset(item)
                or not set(item).issubset({"volume_id", "mount_path", "read_only"})
            ):
                raise ValueError("each volume mount requires volume_id and mount_path")
            volume_id = item["volume_id"]
            mount_path = item["mount_path"]
            read_only = item.get("read_only", False)
            if (
                not isinstance(volume_id, str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", volume_id)
            ):
                raise ValueError("volume_id is invalid")
            if volume_id in volume_ids:
                raise ValueError("config.volumes volume IDs must be unique")
            volume_ids.add(volume_id)
            if (
                not isinstance(mount_path, str) or not mount_path.startswith("/")
                or mount_path == "/" or mount_path.endswith("/") or "//" in mount_path
                or "\\" in mount_path or "," in mount_path
                or any(part in {".", ".."} for part in mount_path.split("/"))
                or any(
                    mount_path == root or mount_path.startswith(root + "/")
                    for root in ("/proc", "/sys", "/dev", "/run", "/etc", "/bin", "/sbin", "/usr", "/lib", "/lib64", "/boot", "/root")
                )
            ):
                raise ValueError("mount_path must be an absolute normalized non-root path")
            if not isinstance(read_only, bool):
                raise ValueError("volume read_only must be a boolean")
            if any(
                mount_path == previous
                or mount_path.startswith(previous + "/")
                or previous.startswith(mount_path + "/")
                for previous in seen_paths
            ):
                raise ValueError("volume mount paths must not overlap")
            seen_paths.append(mount_path)
            normalized.append({
                "volume_id": volume_id,
                "mount_path": mount_path,
                "read_only": read_only,
            })
        return normalized

    def _run(self, args: list[str], check: bool = True):
        try:
            result = self.runner([self.executable, *args], capture_output=True,
                                 text=True, timeout=self.timeout_seconds, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeExecutionError(f"OCI runtime invocation failed: {exc}") from exc
        if check and result.returncode:
            raise RuntimeExecutionError((result.stderr or result.stdout or "OCI runtime failed")[:2000])
        return result

    def _inspect(self, name: str):
        result = self._run(["container", "inspect", name], check=False)
        if result.returncode:
            error = (result.stderr or "").lower()
            if "no such object" in error or "no such container" in error:
                return None
            raise RuntimeExecutionError((result.stderr or "container inspect failed")[:2000])
        try:
            return json.loads(result.stdout)[0]
        except (ValueError, IndexError, TypeError) as exc:
            raise RuntimeExecutionError("Malformed OCI inspect response") from exc

    def _validate_relay_ports(self, ports: list[dict[str, Any]]) -> None:
        if not ports or self.ingress_relay_provider is None:
            return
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
        validator = getattr(self.ingress_relay_provider, "validate_workload_ports", None)
        if callable(validator):
            validator(ports)

    def _cleanup_failed_generation(
        self, node_id: str, scope: Optional[str], workload_id: str,
        generation: int, name: str, volume_mounts: list[dict[str, Any]],
        *, remove_relays: bool,
    ) -> list[str]:
        errors: list[str] = []
        if remove_relays and self.ingress_relay_provider is not None:
            try:
                self.ingress_relay_provider.remove_workload_relays(
                    node_id, scope, workload_id, generation
                )
            except Exception as exc:
                errors.append(f"ingress relay cleanup failed: {exc}")
        try:
            result = self._run(["rm", "-f", name], check=False)
        except Exception as exc:
            errors.append(f"workload removal failed: {exc}")
        else:
            if result.returncode:
                detail = ((result.stderr or "") + " " + (result.stdout or "")).lower()
                if "no such object" not in detail and "no such container" not in detail:
                    errors.append(
                        "workload removal failed: "
                        + (result.stderr or result.stdout or "container removal failed")[:2000]
                    )
        if volume_mounts and isinstance(scope, str) and self.volume_provider is not None:
            try:
                self.volume_provider.detach_workload(
                    scope, workload_id, generation=generation
                )
            except Exception as exc:
                errors.append(f"volume detach failed: {exc}")
        return errors

    @staticmethod
    def _parse_size_bytes(value: str) -> int:
        match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([A-Za-z]+)?\s*", str(value))
        if not match:
            raise RuntimeExecutionError("Malformed OCI resource size")
        unit = (match.group(2) or "B").lower()
        multipliers = {
            "b": 1, "kb": 1000, "kib": 1024,
            "mb": 1000 ** 2, "mib": 1024 ** 2,
            "gb": 1000 ** 3, "gib": 1024 ** 3,
            "tb": 1000 ** 4, "tib": 1024 ** 4,
        }
        if unit not in multipliers:
            raise RuntimeExecutionError("Unsupported OCI resource size unit")
        return int(float(match.group(1)) * multipliers[unit])

    @classmethod
    def _parse_block_io(cls, value: str) -> tuple[int, int]:
        parts = value.split("/")
        if len(parts) != 2:
            raise RuntimeExecutionError("Malformed OCI block I/O statistic")
        return cls._parse_size_bytes(parts[0]), cls._parse_size_bytes(parts[1])

    def resource_usage(self) -> list[dict[str, Any]]:
        """Return current resource counters for AEGIS-owned running containers."""
        listed = self._run(
            ["ps", "--quiet", "--filter", "label=io.aegis.managed=true"],
            check=False,
        )
        if listed.returncode:
            raise RuntimeExecutionError(
                (listed.stderr or "OCI container listing failed")[:2000]
            )
        container_ids = [line.strip() for line in listed.stdout.splitlines() if line.strip()]
        if not container_ids:
            return []
        if len(container_ids) > 1024:
            raise RuntimeExecutionError("Managed OCI container count exceeds telemetry limit")
        stats_result = self._run(
            ["stats", "--no-stream", "--format", "{{json .}}", *container_ids],
            check=False,
        )
        if stats_result.returncode:
            raise RuntimeExecutionError(
                (stats_result.stderr or "OCI resource sampling failed")[:2000]
            )
        by_prefix = {container_id[:12]: container_id for container_id in container_ids}
        samples = []
        for line in stats_result.stdout.splitlines():
            if not line.strip():
                continue
            try:
                stats = json.loads(line)
            except (TypeError, ValueError) as exc:
                raise RuntimeExecutionError("Malformed OCI resource statistics") from exc
            short_id = str(stats.get("ID") or stats.get("Container") or "")[:12]
            container_id = by_prefix.get(short_id)
            if container_id is None:
                raise RuntimeExecutionError("OCI resource sample references an unknown container")
            inspected = self._inspect(container_id)
            if inspected is None or not (inspected.get("State") or {}).get("Running"):
                continue
            config = inspected.get("Config") or {}
            labels = config.get("Labels") or {}
            if labels.get("io.aegis.managed") != "true":
                continue
            if labels.get("io.aegis.component") == "ingress-relay":
                continue
            node_id = labels.get("io.aegis.node")
            workload_id = labels.get("io.aegis.workload")
            generation = labels.get("io.aegis.generation")
            if not node_id or not workload_id:
                raise RuntimeExecutionError("Managed OCI container is missing ownership labels")
            try:
                generation_value = int(generation)
                expected_name = self._name(
                    node_id, workload_id, generation_value, labels.get("io.aegis.scope")
                )
                actual_name = str(inspected.get("Name") or "").lstrip("/")
                if actual_name != expected_name:
                    raise RuntimeExecutionError(
                        "Managed OCI container labels do not match its deterministic identity"
                    )
                cpu_percent = float(str(stats.get("CPUPerc", "0%")).rstrip("%"))
                memory_parts = str(stats.get("MemUsage", "")).split("/")
                if len(memory_parts) != 2:
                    raise ValueError("invalid memory usage")
                memory_used = self._parse_size_bytes(memory_parts[0])
                memory_limit = self._parse_size_bytes(memory_parts[1])
                block_read, block_write = self._parse_block_io(
                    str(stats.get("BlockIO", "0B / 0B"))
                )
                pids = int(stats.get("PIDs", "0"))
            except (TypeError, ValueError) as exc:
                raise RuntimeExecutionError("Malformed OCI resource statistics") from exc
            if (
                generation_value < 1 or cpu_percent < 0 or not math.isfinite(cpu_percent)
                or memory_used < 0 or memory_limit < 0 or pids < 0
            ):
                raise RuntimeExecutionError("OCI resource statistics are out of range")
            samples.append({
                "container_id": container_id,
                "node_id": node_id,
                "scope": labels.get("io.aegis.scope"),
                "workload_id": workload_id,
                "generation": generation_value,
                "cpu_percent": cpu_percent,
                "memory_used_bytes": memory_used,
                "memory_limit_bytes": memory_limit,
                "pids": pids,
                "block_read_bytes": block_read,
                "block_write_bytes": block_write,
            })
        return sorted(samples, key=lambda item: (item["scope"] or "", item["workload_id"]))

    def start(self, node_id: str, workload_id: str, generation: int, payload: Mapping[str, Any]) -> None:
        self._start(node_id, workload_id, generation, payload, scope=payload.get("scope"))

    def start_scoped(
        self, node_id: str, scope: str, workload_id: str,
        generation: int, payload: Mapping[str, Any],
    ) -> None:
        self._validate_scope(scope)
        self._start(node_id, workload_id, generation, payload, scope=scope)

    @staticmethod
    def _validate_scope(scope: str) -> None:
        if not isinstance(scope, str) or not scope.strip():
            raise ValueError("scope must be a non-empty string")

    def _start(
        self, node_id: str, workload_id: str, generation: int,
        payload: Mapping[str, Any], *, scope: Optional[str],
    ) -> None:
        image = payload.get("artifact_id")
        if not isinstance(image, str) or not self.DIGEST.fullmatch(image):
            raise ValueError("artifact_id must be a sha256 image ID")
        config = payload.get("config", {})
        if not isinstance(config, Mapping):
            raise ValueError("config must be an object")
        resource_contract_version = payload.get("resource_contract_version", "1.0")
        if resource_contract_version != "1.0":
            raise ValueError("unsupported workload resource contract version")
        if scope is not None:
            self._validate_scope(scope)
        network_mode = config.get("network_mode", "isolated")
        if not isinstance(network_mode, str) or network_mode not in {"isolated", "project", "overlay"}:
            raise ValueError("network_mode must be isolated or project")
        ports = self._validated_port_mappings(config)
        if ports and network_mode not in {"project", "overlay"}:
            raise ValueError("port mappings require project or overlay networking")
        if network_mode in {"project", "overlay"} and scope is None:
            raise ValueError("project or overlay network mode requires a project scope")
        self._validate_relay_ports(ports)
        volume_mounts = self._validated_volume_mounts(config)
        volume_paths: dict[str, str] = {}
        if volume_mounts:
            if scope is None:
                raise ValueError("persistent volume mounts require a project scope")
            if self.volume_provider is None:
                raise RuntimeExecutionError("persistent volume provider is unavailable")
            for mount in volume_mounts:
                try:
                    volume = self.volume_provider.get_volume(scope, mount["volume_id"])
                except Exception as exc:
                    raise RuntimeExecutionError(
                        f"persistent volume {mount['volume_id']!r} is unavailable"
                    ) from exc
                if getattr(volume, "node_id", None) != node_id:
                    raise RuntimeExecutionError("persistent volume is not local to this node")
                if getattr(volume, "attached_to", None) not in (None, workload_id):
                    raise RuntimeExecutionError("persistent volume is attached to another workload")
                attached_generation = getattr(volume, "attached_generation", None)
                if attached_generation not in (None, generation):
                    raise RuntimeExecutionError("persistent volume is attached to another workload generation")
                path = Path(getattr(volume, "path", ""))
                if (
                    not path.is_absolute() or path.is_symlink() or not path.is_dir()
                    or "," in str(path)
                ):
                    raise RuntimeExecutionError("persistent volume path is invalid or unsafe")
                volume_paths[mount["volume_id"]] = str(path)
        ephemeral_storage_mb = config.get("ephemeral_storage_mb", 0)
        if (
            not isinstance(ephemeral_storage_mb, int)
            or isinstance(ephemeral_storage_mb, bool)
            or ephemeral_storage_mb < 0
        ):
            raise ValueError("ephemeral_storage_mb must be a non-negative integer")
        project_network = None
        if network_mode == "project" and scope is not None:
            project_network = self._ensure_project_network(node_id, scope)
        elif network_mode == "overlay" and scope is not None:
            if self.overlay_network_provider is None:
                raise RuntimeExecutionError("overlay network provider is unavailable")
            try:
                project_network = self.overlay_network_provider.ensure_project_network(scope)
            except OverlayNetworkError as exc:
                raise RuntimeExecutionError(str(exc)) from exc
        name = self._name(node_id, workload_id, generation, scope)
        labels = {
            "io.aegis.managed": "true", "io.aegis.node": node_id,
            "io.aegis.workload": workload_id, "io.aegis.generation": str(generation),
            "io.aegis.resource-contract": resource_contract_version,
        }
        if scope is not None:
            labels["io.aegis.scope"] = scope
        if volume_mounts:
            labels["io.aegis.volume-mounts"] = json.dumps(
                volume_mounts, sort_keys=True, separators=(",", ":")
            )
        if ports and self.ingress_relay_provider is not None:
            labels["io.aegis.ports"] = json.dumps(
                ports, sort_keys=True, separators=(",", ":")
            )
        secret_refs = config.get("secret_refs", {})
        secret_values = payload.get("secret_values", {})
        if not isinstance(secret_refs, Mapping) or not isinstance(secret_values, Mapping):
            raise ValueError("secret references and resolved values must be objects")
        if set(secret_refs) != set(secret_values):
            if secret_refs or secret_values:
                raise ValueError("resolved secret values must exactly match declared secret references")
        if any(
            not isinstance(key, str) or not self.ENV_NAME.fullmatch(key)
            for key in secret_refs
        ):
            raise ValueError("secret reference environment names are invalid")
        if set(secret_refs).intersection(config.get("env", {})):
            raise ValueError("an environment variable cannot have both plaintext and secret values")
        for key, reference in secret_refs.items():
            if (
                not isinstance(reference, Mapping)
                or set(reference) != {"secret_id", "version"}
                or not isinstance(reference.get("secret_id"), str)
                or not reference["secret_id"].strip()
                or not isinstance(reference.get("version"), int)
                or isinstance(reference.get("version"), bool)
                or reference["version"] < 1
            ):
                raise ValueError("secret reference is malformed")
        secret_refs_json = json.dumps(secret_refs, sort_keys=True, separators=(",", ":"))
        if len(secret_refs_json) > 8192:
            raise ValueError("secret reference metadata exceeds the supported size")
        if secret_refs:
            labels["io.aegis.secret-refs"] = secret_refs_json
        readiness_probe = payload.get("readiness_probe")
        if readiness_probe is not None:
            if readiness_probe != "oci_healthcheck":
                raise ValueError("readiness_probe is not allow-listed")
            labels["io.aegis.readiness_probe"] = readiness_probe
        existing = self._inspect(name)
        if existing is not None:
            actual = existing.get("Config", {}).get("Labels") or {}
            actual_contract_version = actual.get(
                "io.aegis.resource-contract", "1.0"
            )
            if actual_contract_version != resource_contract_version:
                raise RuntimeExecutionError(
                    "Existing workload generation uses a different resource contract version"
                )
            if any(
                actual.get(k) != v for k, v in labels.items()
                if k != "io.aegis.resource-contract"
            ):
                raise RuntimeExecutionError("Container name belongs to a different workload")
            if existing.get("Config", {}).get("Image") != image:
                raise RuntimeExecutionError("Existing workload generation uses a different image")
            host = existing.get("HostConfig", {}) or {}
            expected_network = project_network or "none"
            if host.get("NetworkMode", "none") != expected_network:
                raise RuntimeExecutionError("Existing workload generation uses a different network mode")
            if ephemeral_storage_mb:
                storage_options = host.get("StorageOpt") or {}
                if storage_options.get("size") != f"{ephemeral_storage_mb}m":
                    raise RuntimeExecutionError(
                        "Existing workload generation uses a different ephemeral storage quota"
                    )
            actual_binds = {
                mount.get("Destination"): (mount.get("Source"), bool(mount.get("RW")))
                for mount in existing.get("Mounts", []) or []
                if mount.get("Type") == "bind"
            }
            expected_binds = {
                mount["mount_path"]: (
                    volume_paths[mount["volume_id"]], not mount["read_only"]
                )
                for mount in volume_mounts
            }
            if actual_binds != expected_binds:
                raise RuntimeExecutionError("Existing workload generation uses different persistent volume mounts")
            if volume_mounts:
                try:
                    for mount in volume_mounts:
                        attached_path = self.volume_provider.attach(
                            scope, mount["volume_id"], workload_id, generation=generation
                        )
                        if str(Path(attached_path).resolve()) != volume_paths[mount["volume_id"]]:
                            raise RuntimeExecutionError("persistent volume path changed during attachment")
                except Exception:
                    self.volume_provider.detach_workload(
                        scope, workload_id, generation=generation
                    )
                    raise
            existing_running = bool((existing.get("State") or {}).get("Running"))
            if not existing_running:
                self._run(["start", name])
            if ports and self.ingress_relay_provider is not None:
                try:
                    self.ingress_relay_provider.ensure_workload_relays(
                        node_id, scope, workload_id, generation, project_network, ports
                    )
                except Exception as exc:
                    if not existing_running:
                        try:
                            stopped = self._run(["stop", "--time", "10", name], check=False)
                        except Exception as stop_exc:
                            raise RuntimeExecutionError(
                                f"{exc}; failed to restore stopped workload state: {stop_exc}"
                            ) from exc
                        if stopped.returncode:
                            detail = ((stopped.stderr or "") + " " + (stopped.stdout or "")).lower()
                            if "no such object" not in detail and "no such container" not in detail:
                                raise RuntimeExecutionError(
                                    f"{exc}; failed to restore stopped workload state: "
                                    + (stopped.stderr or stopped.stdout or "stop failed")[:2000]
                                ) from exc
                    raise
            if readiness_probe == "oci_healthcheck":
                try:
                    self._wait_until_healthy(name, workload_id, generation, scope)
                except Exception as exc:
                    cleanup_errors = self._cleanup_failed_generation(
                        node_id, scope, workload_id, generation, name,
                        volume_mounts,
                        remove_relays=(
                            self.ingress_relay_provider is not None
                            and scope is not None
                            and (bool(ports) or bool(actual.get("io.aegis.ports")))
                        ),
                    )
                    if cleanup_errors:
                        raise RuntimeExecutionError(
                            f"{exc}; cleanup failed: {'; '.join(cleanup_errors)}"
                        ) from exc
                    raise
                self._retire_older_generations(node_id, scope, workload_id, generation)
            return
        self._run(["image", "inspect", image])
        network_args = (
            ["--network", project_network, "--network-alias", workload_id]
            if project_network else ["--network=none"]
        )
        args = [
            "create", "--name", name, "--pull=never", *network_args,
            "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
            "--pids-limit=128", "--restart",
            self.RESTART.get(config.get("restart_policy", "never"), "no"),
        ]
        if self.ingress_relay_provider is None:
            for port in ports:
                args.extend([
                    "--publish",
                    f"{port['host_ip']}:{port['host_port']}:{port['container_port']}/{port['protocol']}",
                ])
        for mount in volume_mounts:
            mount_arg = (
                f"type=bind,source={volume_paths[mount['volume_id']]},"
                f"target={mount['mount_path']}"
            )
            if mount["read_only"]:
                mount_arg += ",readonly"
            args.extend(["--mount", mount_arg])
        if ephemeral_storage_mb:
            # Docker fails the create request when the backing storage driver
            # cannot enforce this quota; AEGIS never silently drops the limit.
            args.extend(["--storage-opt", f"size={ephemeral_storage_mb}m"])
        for key, value in labels.items():
            args.extend(["--label", f"{key}={value}"])
        cpu = config.get("cpu_millis", 1000)
        memory = config.get("memory_mb", 512)
        if not isinstance(cpu, int) or isinstance(cpu, bool) or cpu < 1:
            raise ValueError("cpu_millis must be a positive integer")
        if not isinstance(memory, int) or isinstance(memory, bool) or memory < 1:
            raise ValueError("memory_mb must be a positive integer")
        args.extend(["--cpus", f"{cpu / 1000:.3f}", "--memory", f"{memory}m"])
        workdir = config.get("working_directory")
        if workdir is not None:
            if not isinstance(workdir, str) or not workdir.startswith("/") or ".." in workdir.split("/"):
                raise ValueError("working_directory must be an absolute normalized path")
            args.extend(["--workdir", workdir])
        env = config.get("env", {})
        if not isinstance(env, Mapping):
            raise ValueError("env must be an object")
        environment = dict(env)
        for key, value in secret_values.items():
            if (
                not isinstance(key, str) or not self.ENV_NAME.fullmatch(key)
                or not isinstance(value, str)
                or any(char in value for char in ("\x00", "\r", "\n"))
            ):
                raise ValueError("resolved secret environment values must be valid single-line strings")
            environment[key] = value
        for key, value in environment.items():
            if (
                not isinstance(key, str) or not self.ENV_NAME.fullmatch(key)
                or not isinstance(value, str)
                or any(char in value for char in ("\\x00", "\\r", "\\n"))
            ):
                raise ValueError("environment values must be valid single-line strings")
        env_file = None
        try:
            if environment:
                descriptor, env_file = tempfile.mkstemp(prefix="aegis-env-", dir=self.secret_tmp_dir)
                os.close(descriptor)
                try:
                    secure_private_path(env_file)
                    if hasattr(os, "fchmod"):
                        os.fchmod(descriptor, 0o600)
                    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                        for key, value in sorted(environment.items()):
                            handle.write(f"{key}={value}\n")
                        handle.flush()
                        os.fsync(handle.fileno())
                except Exception:
                    try:
                        Path(env_file).unlink(missing_ok=True)
                    except OSError:
                        pass
                    raise
                args.extend(["--env-file", env_file])
            args.append(image)
            try:
                if volume_mounts:
                    for mount in volume_mounts:
                        attached_path = self.volume_provider.attach(
                            scope, mount["volume_id"], workload_id, generation=generation
                        )
                        if str(Path(attached_path).resolve()) != volume_paths[mount["volume_id"]]:
                            raise RuntimeExecutionError("persistent volume path changed during attachment")
                self._run(args)
                self._run(["start", name])
                if readiness_probe == "oci_healthcheck":
                    self._wait_until_healthy(name, workload_id, generation, scope)
                if ports and self.ingress_relay_provider is not None:
                    self.ingress_relay_provider.ensure_workload_relays(
                        node_id, scope, workload_id, generation, project_network, ports
                    )
            except Exception as exc:
                cleanup_errors = self._cleanup_failed_generation(
                    node_id, scope, workload_id, generation, name, volume_mounts,
                    remove_relays=(
                        bool(ports) and self.ingress_relay_provider is not None
                        and scope is not None
                    ),
                )
                if cleanup_errors:
                    raise RuntimeExecutionError(
                        f"{exc}; cleanup failed: {'; '.join(cleanup_errors)}"
                    ) from exc
                raise
            if readiness_probe == "oci_healthcheck":
                # Promotion is node-local and happens only after the candidate
                # reports healthy. A failed candidate is removed above while
                # the previous generation remains available.
                self._retire_older_generations(node_id, scope, workload_id, generation)
        finally:
            if env_file is not None:
                try:
                    os.unlink(env_file)
                except FileNotFoundError:
                    pass

    def _wait_until_healthy(
        self, name: str, workload_id: str, generation: int, scope: Optional[str],
    ) -> None:
        deadline = self.monotonic() + self.readiness_timeout_seconds
        while True:
            item = self._inspect(name)
            if item is None:
                raise RuntimeExecutionError("candidate workload disappeared before readiness")
            state = item.get("State", {}) or {}
            if not state.get("Running"):
                raise RuntimeExecutionError("candidate workload exited before readiness")
            config = item.get("Config", {}) or {}
            if config.get("Healthcheck") is None:
                raise RuntimeExecutionError(
                    "oci_healthcheck readiness requires an image healthcheck"
                )
            health = state.get("Health") or {}
            status = health.get("Status")
            if status == "healthy":
                return
            if status == "unhealthy":
                raise RuntimeExecutionError("candidate workload failed its OCI healthcheck")
            if status not in {"starting", None}:
                raise RuntimeExecutionError(
                    f"candidate workload reported unsupported health state: {status!r}"
                )
            remaining = deadline - self.monotonic()
            if remaining <= 0:
                raise RuntimeExecutionError(
                    f"candidate workload did not become healthy within {self.readiness_timeout_seconds:g} seconds"
                )
            self.sleeper(min(self.readiness_poll_interval_seconds, remaining))

    def _retire_older_generations(
        self, node_id: str, scope: Optional[str], workload_id: str, generation: int,
    ) -> tuple[int, ...]:
        if scope is None:
            return ()
        retired = []
        observations = self.list_managed_workloads(node_id)
        for observation in observations:
            resource = observation.get("resource")
            spec = observation.get("spec")
            if (
                observation.get("scope") != scope
                or not isinstance(resource, ResourceRef)
                or resource.resource_id != workload_id
                or not isinstance(spec, Mapping)
            ):
                continue
            previous_generation = spec.get("generation")
            if (
                not isinstance(previous_generation, int)
                or isinstance(previous_generation, bool)
                or previous_generation >= generation
            ):
                continue
            previous_name = self._name(
                node_id, workload_id, previous_generation, scope
            )
            # _owned revalidates AEGIS ownership labels before any destructive
            # action; a same-name foreign container is never stopped or removed.
            self.stop_scoped(
                node_id, scope, workload_id, previous_generation
            )
            result = self._run(["rm", previous_name], check=False)
            if result.returncode:
                raise RuntimeExecutionError(
                    f"candidate is healthy but previous generation {previous_generation} could not be retired"
                )
            retired.append(previous_generation)
        return tuple(sorted(retired))

    def load_artifact(
        self, archive_path: str, expected_artifact_id: str, *,
        max_archive_bytes: int = 10 * 1024 * 1024 * 1024,
    ) -> str:
        """Import a transferred OCI archive and verify the immutable image ID."""
        if not isinstance(expected_artifact_id, str) or not self.DIGEST.fullmatch(
            expected_artifact_id
        ):
            raise ValueError("expected_artifact_id must be a sha256 image ID")
        if (
            not isinstance(max_archive_bytes, int) or isinstance(max_archive_bytes, bool)
            or max_archive_bytes < 1
        ):
            raise ValueError("max_archive_bytes must be a positive integer")
        if not isinstance(archive_path, str) or not archive_path.strip():
            raise ValueError("archive_path is required")
        path = Path(archive_path).expanduser()
        if path.is_symlink():
            raise RuntimeExecutionError("OCI artifact archive cannot be a symlink")
        try:
            resolved = path.resolve(strict=True)
        except OSError as exc:
            raise RuntimeExecutionError("OCI artifact archive does not exist") from exc
        if not resolved.is_file():
            raise RuntimeExecutionError("OCI artifact archive must be a regular file")
        if resolved.stat().st_size < 1 or resolved.stat().st_size > max_archive_bytes:
            raise RuntimeExecutionError("OCI artifact archive size is outside configured limits")
        self._run(["load", "--input", str(resolved)])
        inspected = self._run([
            "image", "inspect", "--format", "{{.Id}}", expected_artifact_id,
        ])
        actual_artifact_id = inspected.stdout.strip()
        if actual_artifact_id != expected_artifact_id:
            raise RuntimeExecutionError(
                "imported OCI artifact ID does not match the signed expected image ID"
            )
        return actual_artifact_id

    def _owned(
        self, node_id: str, workload_id: str, generation: int,
        scope: Optional[str] = None,
    ):
        if scope is not None:
            self._validate_scope(scope)
        name = self._name(node_id, workload_id, generation, scope)
        item = self._inspect(name)
        if item is None:
            return name, None
        labels = item.get("Config", {}).get("Labels") or {}
        expected = {
            "io.aegis.managed": "true", "io.aegis.node": node_id,
            "io.aegis.workload": workload_id, "io.aegis.generation": str(generation),
        }
        if scope is not None:
            expected["io.aegis.scope"] = scope
        if any(labels.get(key) != value for key, value in expected.items()):
            raise RuntimeExecutionError("Refusing to operate on a container not owned by this workload")
        return name, item

    def stop(self, node_id: str, workload_id: str, generation: int) -> None:
        self.stop_scoped(node_id, None, workload_id, generation)

    def stop_scoped(
        self, node_id: str, scope: Optional[str], workload_id: str, generation: int
    ) -> None:
        name, item = self._owned(node_id, workload_id, generation, scope)
        if self.ingress_relay_provider is not None:
            self.ingress_relay_provider.remove_workload_relays(
                node_id, scope, workload_id, generation
            )
        if item is not None and item.get("State", {}).get("Running"):
            self._run(["stop", "--time", "10", name])
        if self.volume_provider is not None and isinstance(scope, str):
            detach = getattr(self.volume_provider, "detach_workload", None)
            if callable(detach):
                detach(scope, workload_id, generation=generation)

    def restart(self, node_id: str, workload_id: str, generation: int) -> None:
        self.restart_scoped(node_id, None, workload_id, generation)

    def restart_scoped(
        self, node_id: str, scope: Optional[str], workload_id: str, generation: int
    ) -> None:
        name, item = self._owned(node_id, workload_id, generation, scope)
        if item is None:
            raise RuntimeExecutionError("Workload does not exist")
        labels = (item.get("Config") or {}).get("Labels") or {}
        was_running = bool((item.get("State") or {}).get("Running"))
        ports: list[dict[str, Any]] = []
        network = None
        if self.ingress_relay_provider is not None:
            raw_ports = labels.get("io.aegis.ports")
            if raw_ports:
                try:
                    parsed_ports = json.loads(raw_ports)
                    ports = self._validated_port_mappings({"ports": parsed_ports})
                except (ValueError, TypeError, AttributeError) as exc:
                    raise RuntimeExecutionError("workload ingress port metadata is malformed") from exc
                network = ((item.get("HostConfig") or {}).get("NetworkMode"))
                if not isinstance(scope, str) or not isinstance(network, str) or network in {"none", "bridge"}:
                    raise RuntimeExecutionError("cannot restore ingress relay without a project network")
                self._validate_relay_ports(ports)
        if was_running:
            self._run(["restart", "--time", "10", name])
        else:
            self._run(["start", name])
        if ports and self.ingress_relay_provider is not None:
            try:
                self.ingress_relay_provider.ensure_workload_relays(
                    node_id, scope, workload_id, generation, network, ports
                )
            except Exception as exc:
                if not was_running:
                    errors = []
                    try:
                        stopped = self._run(["stop", "--time", "10", name], check=False)
                    except Exception as stop_exc:
                        errors.append(f"restore stopped workload failed: {stop_exc}")
                    else:
                        if stopped.returncode:
                            detail = ((stopped.stderr or "") + " " + (stopped.stdout or "")).lower()
                            if "no such object" not in detail and "no such container" not in detail:
                                errors.append(
                                    "restore stopped workload failed: "
                                    + (stopped.stderr or stopped.stdout or "stop failed")[:2000]
                                )
                    try:
                        self.ingress_relay_provider.remove_workload_relays(
                            node_id, scope, workload_id, generation
                        )
                    except Exception as cleanup_exc:
                        errors.append(f"ingress relay cleanup failed: {cleanup_exc}")
                    if errors:
                        raise RuntimeExecutionError(
                            f"{exc}; restart rollback failed: {'; '.join(errors)}"
                        ) from exc
                raise

    def inspect(self, node_id: str, workload_id: str, generation: int) -> Mapping[str, Any]:
        return self.inspect_scoped(node_id, None, workload_id, generation)

    def inspect_scoped(
        self, node_id: str, scope: Optional[str], workload_id: str, generation: int
    ) -> Mapping[str, Any]:
        _, item = self._owned(node_id, workload_id, generation, scope)
        if item is None:
            return {"exists": False, "running": False}
        state = item.get("State", {})
        health = state.get("Health") or {}
        config = item.get("Config") or {}
        return {
            "exists": True, "running": bool(state.get("Running")),
            "status": state.get("Status"), "image": item.get("Image"),
            "container_id": item.get("Id"),
            "health_status": health.get("Status"),
            "healthcheck_configured": config.get("Healthcheck") is not None,
        }

    def list_managed_workloads(self, node_id: str) -> tuple[dict[str, Any], ...]:
        """Observe only containers carrying AEGIS ownership and node labels."""
        result = self._run([
            "container", "ls", "--all", "--quiet",
            "--filter", "label=io.aegis.managed=true",
        ])
        identifiers = [line.strip() for line in result.stdout.splitlines() if line.strip()]
        if not identifiers:
            return ()
        inspected = self._run(["container", "inspect", *identifiers])
        try:
            containers = json.loads(inspected.stdout)
        except (ValueError, TypeError) as exc:
            raise RuntimeExecutionError("Malformed OCI workload listing") from exc
        observations = []
        for item in containers:
            labels = item.get("Config", {}).get("Labels") or {}
            if labels.get("io.aegis.managed") != "true" or labels.get("io.aegis.node") != node_id:
                continue
            if labels.get("io.aegis.component") == "ingress-relay":
                continue
            scope = labels.get("io.aegis.scope")
            workload_id = labels.get("io.aegis.workload")
            try:
                generation = int(labels.get("io.aegis.generation", ""))
            except (TypeError, ValueError):
                continue
            if not isinstance(scope, str) or not scope.strip() or not workload_id or generation < 1:
                continue
            state = item.get("State", {})
            config = item.get("Config", {})
            health = state.get("Health") or {}
            host = item.get("HostConfig", {})
            raw_secret_refs = labels.get("io.aegis.secret-refs", "{}")
            try:
                secret_refs = json.loads(raw_secret_refs)
            except (TypeError, ValueError) as exc:
                raise RuntimeExecutionError("Malformed AEGIS secret-reference labels") from exc
            if not isinstance(secret_refs, dict):
                raise RuntimeExecutionError("Malformed AEGIS secret-reference labels")
            env = {}
            for entry in config.get("Env") or ():
                if isinstance(entry, str) and "=" in entry:
                    key, value = entry.split("=", 1)
                    # Never persist resolved secret values into observed state.
                    if key not in secret_refs:
                        env[key] = value
            restart_name = (host.get("RestartPolicy") or {}).get("Name", "no")
            restart_policy = {"no": "never", "on-failure": "on-failure", "always": "always"}.get(restart_name)
            network_value = host.get("NetworkMode", "none")
            network_mode = (
                "isolated" if network_value == "none"
                else "project" if isinstance(network_value, str) and network_value.startswith("aegis-net-")
                else "unsupported"
            )
            actual_ports = []
            for container_binding, bindings in (host.get("PortBindings") or {}).items():
                try:
                    container_port, protocol = container_binding.split("/", 1)
                    container_port = int(container_port)
                except (ValueError, AttributeError):
                    continue
                for binding in bindings or ():
                    try:
                        host_port = int(binding.get("HostPort", ""))
                    except (TypeError, ValueError):
                        continue
                    mapped = {
                        "container_port": container_port,
                        "host_port": host_port,
                        "protocol": protocol,
                    }
                    host_ip = binding.get("HostIp", "")
                    if host_ip not in {"127.0.0.1", "::1"}:
                        mapped["host_ip"] = host_ip
                    actual_ports.append(mapped)
            actual_ports.sort(
                key=lambda item: (
                    item["container_port"], item["host_port"], item["protocol"]
                )
            )
            relay_ports = labels.get("io.aegis.ports")
            if relay_ports is not None:
                try:
                    actual_ports = self._validated_port_mappings(
                        {"ports": json.loads(relay_ports)}
                    )
                except (TypeError, ValueError) as exc:
                    raise RuntimeExecutionError("Malformed AEGIS ingress port labels") from exc
            actual_config = {
                "cpu_millis": round((host.get("NanoCpus") or 1_000_000_000) / 1_000_000),
                "memory_mb": max(1, round((host.get("Memory") or 536_870_912) / 1_048_576)),
                "env": env,
                "restart_policy": restart_policy or "never",
                "network_mode": network_mode,
                "ports": actual_ports,
            }
            if secret_refs:
                actual_config["secret_refs"] = secret_refs
            if config.get("WorkingDir"):
                actual_config["working_directory"] = config["WorkingDir"]
            running = bool(state.get("Running"))
            observations.append({
                "scope": scope,
                "resource": ResourceRef(
                    resource_id=workload_id, resource_type="workload",
                    provider="local", ownership=Ownership.AEGIS,
                    metadata={
                        "node_id": node_id,
                        "runtime_status": state.get("Status", "unknown"),
                        "running": running,
                        "exit_code": state.get("ExitCode"),
                        "started_at": state.get("StartedAt"),
                        "finished_at": state.get("FinishedAt"),
                    },
                ),
                "spec": {
                    "generation": generation,
                    "runtime": "oci",
                    "artifact_id": config.get("Image"),
                    "config": actual_config,
                    "_aegis_running": running,
                    "_aegis_status": state.get("Status", "unknown"),
                    "_aegis_healthcheck_configured": config.get("Healthcheck") is not None,
                    "_aegis_health_status": health.get("Status"),
                    **({"readiness_probe": labels["io.aegis.readiness_probe"]}
                       if labels.get("io.aegis.readiness_probe") else {}),
                },
            })
        return tuple(observations)

    def list_managed_images(self) -> tuple[ManagedImage, ...]:
        """List only images explicitly labelled and tagged by the AEGIS builder."""
        listed = self._run([
            "image", "ls", "--no-trunc", "--quiet",
            "--filter", "label=io.aegis.managed=true",
        ], check=False)
        if listed.returncode:
            raise RuntimeExecutionError(
                (listed.stderr or "OCI image listing failed")[:2000]
            )
        identifiers = sorted(set(
            line.strip() for line in listed.stdout.splitlines()
            if line.strip()
        ))
        if len(identifiers) > 10000:
            raise RuntimeExecutionError("Managed OCI image count exceeds garbage-collection limit")
        records = []
        for image_id in identifiers:
            if not self.DIGEST.fullmatch(image_id):
                raise RuntimeExecutionError("OCI image listing returned a non-immutable image ID")
            inspected = self._run(["image", "inspect", image_id], check=False)
            if inspected.returncode:
                detail = (inspected.stderr or "").lower()
                if "no such image" in detail or "not found" in detail:
                    continue
                raise RuntimeExecutionError(
                    (inspected.stderr or "OCI image inspection failed")[:2000]
                )
            try:
                values = json.loads(inspected.stdout)
                if not isinstance(values, list) or len(values) != 1:
                    raise ValueError("unexpected image inspect result")
                image = values[0]
                if image.get("Id") != image_id:
                    raise ValueError("inspected image identity differs from requested ID")
                labels = (image.get("Config") or {}).get("Labels") or {}
                if labels.get("io.aegis.managed") != "true":
                    continue
                build_id = labels.get("io.aegis.build-id")
                if not isinstance(build_id, str) or not re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", build_id
                ):
                    continue
                created = datetime.fromisoformat(
                    str(image.get("Created", "")).replace("Z", "+00:00")
                )
                if created.tzinfo is None:
                    raise ValueError("image creation time has no timezone")
                tags = tuple(sorted({
                    tag for tag in (image.get("RepoTags") or ())
                    if isinstance(tag, str) and re.fullmatch(
                        r"aegis-build:[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", tag
                    )
                }))
            except (TypeError, ValueError, AttributeError) as exc:
                raise RuntimeExecutionError("Malformed OCI managed image metadata") from exc
            if tags:
                records.append(ManagedImage(image_id, created, tags))
        return tuple(records)

    def list_container_image_ids(self) -> frozenset[str]:
        """Return image IDs used by every container, including stopped containers."""
        listed = self._run([
            "container", "ls", "--all", "--quiet", "--no-trunc",
        ], check=False)
        if listed.returncode:
            raise RuntimeExecutionError(
                (listed.stderr or "OCI container listing failed")[:2000]
            )
        identifiers = sorted(set(
            line.strip() for line in listed.stdout.splitlines() if line.strip()
        ))
        if len(identifiers) > 10000:
            raise RuntimeExecutionError("OCI container count exceeds image-GC safety limit")
        if not identifiers:
            return frozenset()
        inspected = self._run(["container", "inspect", *identifiers], check=False)
        if inspected.returncode:
            raise RuntimeExecutionError(
                (inspected.stderr or "OCI container inspection failed")[:2000]
            )
        try:
            containers = json.loads(inspected.stdout)
            if not isinstance(containers, list):
                raise ValueError("unexpected container inspect result")
            image_ids = set()
            for container in containers:
                image_id = container.get("Image")
                if not isinstance(image_id, str) or not self.DIGEST.fullmatch(image_id):
                    raise ValueError("container image identity is invalid")
                image_ids.add(image_id)
            return frozenset(image_ids)
        except (TypeError, ValueError, AttributeError) as exc:
            raise RuntimeExecutionError("Malformed OCI container image references") from exc

    def remove_managed_image_tag(
        self, tag: str, *, expected_image_id: str
    ) -> None:
        """Remove one AEGIS tag only if it still resolves to the inspected image."""
        if not isinstance(tag, str) or not re.fullmatch(
            r"aegis-build:[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", tag
        ):
            raise ValueError("only validated aegis-build tags may be removed")
        if not isinstance(expected_image_id, str) or not self.DIGEST.fullmatch(expected_image_id):
            raise ValueError("expected_image_id must be an immutable sha256 image ID")
        inspected = self._run(["image", "inspect", tag], check=False)
        if inspected.returncode:
            raise RuntimeExecutionError(
                (inspected.stderr or "OCI image tag inspection failed")[:2000]
            )
        try:
            values = json.loads(inspected.stdout)
            if not isinstance(values, list) or len(values) != 1:
                raise ValueError("unexpected image inspect result")
            actual_image_id = values[0].get("Id")
        except (TypeError, ValueError, AttributeError) as exc:
            raise RuntimeExecutionError("Malformed OCI image tag inspection") from exc
        if actual_image_id != expected_image_id:
            raise RuntimeExecutionError(
                "OCI image tag changed after garbage-collection candidate inspection"
            )
        result = self._run(["image", "rm", tag], check=False)
        if result.returncode:
            raise RuntimeExecutionError(
                (result.stderr or "OCI image tag removal failed")[:2000]
            )


class NodeAgent:
    """Lease-claiming node worker; revalidates authority and generation before execution."""
    def __init__(self, *, node_id: str, inbox: AgentCommandInbox, runtime: WorkloadRuntime,
                 current_controller: Callable[[], tuple[str, int]],
                 desired_generation: Callable[[str], Optional[int]],
                 desired_generation_for_scope: Optional[Callable[[str, str], Optional[int]]] = None,
                 secret_resolver: Optional[Callable[[str, Mapping[str, Any]], Mapping[str, str]]] = None,
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
                 worker_id: Optional[str] = None,
                 claim_lease_seconds: int = 300,
                 acknowledgement_sink: Optional[Callable[[Any], None]] = None):
        if not node_id.strip() or inbox.local_node_id != node_id:
            raise ValueError("node and inbox identities must match")
        self.node_id, self.inbox, self.runtime = node_id, inbox, runtime
        if not isinstance(claim_lease_seconds, int) or isinstance(claim_lease_seconds, bool) or claim_lease_seconds < 1:
            raise ValueError("claim_lease_seconds must be a positive integer")
        if desired_generation_for_scope is not None and not callable(desired_generation_for_scope):
            raise ValueError("desired_generation_for_scope must be callable")
        if secret_resolver is not None and not callable(secret_resolver):
            raise ValueError("secret_resolver must be callable")
        self.current_controller = current_controller
        self.desired_generation = desired_generation
        self.desired_generation_for_scope = (
            desired_generation_for_scope
            or getattr(inbox, "desired_generation_for_scope", None)
        )
        self.secret_resolver = secret_resolver
        self.clock = clock
        self.worker_id = worker_id or f"{node_id}-{uuid.uuid4()}"
        self.claim_lease_seconds = claim_lease_seconds
        self.acknowledgement_sink = acknowledgement_sink
        self._lock = threading.Lock()

    def run_once(self, limit: int = 32) -> tuple[AgentRunResult, ...]:
        if limit < 1:
            raise ValueError("limit must be positive")
        if not self._lock.acquire(blocking=False):
            return ()
        try:
            self.flush_acknowledgements()
            claimed = self.inbox.claim_pending(
                self.worker_id, limit=limit,
                lease_seconds=self.claim_lease_seconds, now=self.clock(),
            )
            results = tuple(self._process(row, self.worker_id) for row in claimed)
            self.flush_acknowledgements()
            return results
        finally:
            self._lock.release()

    def build_heartbeat(
        self,
        *,
        capabilities: tuple[str, ...] = (),
        health: Optional[Mapping[str, Any]] = None,
    ) -> NodeHeartbeat:
        """Build a signed-transport-ready heartbeat from the local runtime."""
        now = self.clock()
        if now.tzinfo is None:
            raise ValueError("node-agent clock must be timezone-aware")
        observations = ()
        list_workloads = getattr(self.runtime, "list_managed_workloads", None)
        if callable(list_workloads):
            observations = list_workloads(self.node_id)
        grouped: dict[str, list[ResourceState]] = {}
        for item in observations:
            scope = item["scope"]
            grouped.setdefault(scope, []).append(
                ResourceState(item["resource"], item["spec"])
            )
        actual_states = tuple(
            ActualState(
                tuple(resources), scope=scope, observed_at=now.isoformat()
            )
            for scope, resources in sorted(grouped.items())
        )
        return NodeHeartbeat(
            node_id=self.node_id,
            sent_at=now.astimezone(timezone.utc).isoformat(),
            capabilities=capabilities,
            health=dict(health or {}),
            actual_states=actual_states,
        )

    def send_heartbeat(
        self,
        sink: Callable[[NodeHeartbeat], Any],
        *,
        capabilities: tuple[str, ...] = (),
        health: Optional[Mapping[str, Any]] = None,
    ) -> Any:
        """Send a heartbeat; the caller schedules this at its desired interval."""
        return sink(self.build_heartbeat(capabilities=capabilities, health=health))

    def flush_acknowledgements(self, *, limit: int = 32) -> int:
        """Deliver persisted terminal results; failures remain queued for retry."""
        if self.acknowledgement_sink is None:
            return 0
        delivered = 0
        for acknowledgement in self.inbox.unreported_acknowledgements(
            limit=limit, now=self.clock()
        ):
            try:
                self.acknowledgement_sink(acknowledgement)
                self.inbox.mark_acknowledgement_reported(
                    acknowledgement.command_id, now=self.clock()
                )
                delivered += 1
            except Exception as exc:
                self.inbox.record_acknowledgement_delivery_failure(
                    acknowledgement.command_id, str(exc), now=self.clock()
                )
        return delivered


    @staticmethod
    def _storage_record(value: Any) -> Mapping[str, Any]:
        data = dict(vars(value))
        # Host filesystem paths are node-private implementation details and
        # must never cross the controller mTLS boundary.
        data.pop("path", None)
        data.pop("archive_path", None)
        return data

    def _manage_storage(self, payload: Mapping[str, Any]) -> Mapping[str, Any]:
        provider = getattr(self.runtime, "volume_provider", None)
        if provider is None:
            raise RuntimeExecutionError("node persistent volume provider is unavailable")
        action = payload["action"]
        if action == "provision":
            provision_options = (
                {"inode_limit": payload["inode_limit"]}
                if "inode_limit" in payload else {}
            )
            record = provider.provision(
                payload["scope"], payload["volume_id"],
                payload["capacity_bytes"], **provision_options
            )
            return {"volume": self._storage_record(record)}
        if action == "inspect":
            return {"volume": self._storage_record(
                provider.get_volume(payload["scope"], payload["volume_id"])
            )}
        if action == "delete":
            return {"deleted": bool(provider.delete(payload["scope"], payload["volume_id"]))}
        if action == "snapshot":
            record = provider.create_snapshot(
                payload["scope"], payload["volume_id"], payload.get("snapshot_id")
            )
            return {"snapshot": self._storage_record(record)}
        if action == "restore_snapshot":
            source = provider.get_snapshot(payload["snapshot_id"])
            if source.scope != payload["scope"]:
                raise _StorageScopeViolation("snapshot restore scope does not match the requested scope")
            record = provider.restore_snapshot(
                payload["snapshot_id"], payload["new_volume_id"],
                capacity_bytes=payload.get("capacity_bytes"),
            )
            return {"volume": self._storage_record(record)}
        if action == "backup":
            source = provider.get_snapshot(payload["snapshot_id"])
            if source.scope != payload["scope"]:
                raise _StorageScopeViolation("backup snapshot scope does not match the requested scope")
            record = provider.create_backup(
                payload["snapshot_id"], payload.get("backup_id")
            )
            return {"backup": self._storage_record(record)}
        if action == "list_volumes":
            records = provider.list_volumes(payload["scope"])
            return {"volumes": [self._storage_record(item) for item in records]}
        if action == "list_snapshots":
            records = provider.list_snapshots(payload["scope"], payload.get("volume_id"))
            return {"snapshots": [self._storage_record(item) for item in records]}
        if action == "list_backups":
            records = provider.list_backups(payload["scope"], payload.get("volume_id"))
            return {"backups": [self._storage_record(item) for item in records]}
        if action == "delete_snapshot":
            source = provider.get_snapshot(payload["snapshot_id"])
            if source.scope != payload["scope"]:
                raise _StorageScopeViolation("snapshot delete scope does not match the requested scope")
            return {"deleted": bool(provider.delete_snapshot(payload["snapshot_id"]))}
        if action == "delete_backup":
            source = provider.get_backup(payload["backup_id"])
            if source.scope != payload["scope"]:
                raise _StorageScopeViolation("backup delete scope does not match the requested scope")
            return {"deleted": bool(provider.delete_backup(payload["backup_id"]))}
        raise ValueError("storage action is not allow-listed")

    def _process(self, row: Mapping[str, Any], worker_id: str) -> AgentRunResult:
        now = self.clock()
        if now.tzinfo is None:
            raise ValueError("agent clock must be timezone-aware")
        status, detail = AcknowledgementStatus.SUCCEEDED, None
        try:
            deadline = datetime.fromisoformat(row["deadline"])
            if deadline.tzinfo is None or deadline.astimezone(timezone.utc) <= now.astimezone(timezone.utc):
                raise PermissionError("command expired before execution")
            controller, epoch = self.current_controller()
            if row["controller_id"] != controller or int(row["controller_epoch"]) != int(epoch):
                raise PermissionError("controller fence changed before execution")
            payload = row["payload"]
            scope = payload.get("scope") if isinstance(payload, Mapping) else None
            op = AgentOperation(row["operation"])
            if op == AgentOperation.MANAGE_STORAGE:
                generation = None
            elif self.desired_generation_for_scope is not None and isinstance(scope, str):
                generation = self.desired_generation_for_scope(row["workload_id"], scope)
            else:
                generation = self.desired_generation(row["workload_id"])
            command_generation = int(row["workload_generation"])
            if op == AgentOperation.MANAGE_STORAGE:
                try:
                    result = self._manage_storage(payload)
                except _StorageScopeViolation:
                    raise
                except Exception as exc:
                    # Provider errors can contain host paths or subprocess
                    # details; only the exception type crosses the mTLS link.
                    raise RuntimeExecutionError(
                        f"remote storage operation failed: {type(exc).__name__}"
                    ) from exc
                detail = json.dumps(
                    result, sort_keys=True, separators=(",", ":")
                )[:2000]
                raise _StorageCommandCompleted(detail)
            if op in {AgentOperation.START_WORKLOAD, AgentOperation.RESTART_WORKLOAD}:
                if generation is None or int(generation) != command_generation:
                    raise PermissionError("workload generation is no longer desired")
            elif op == AgentOperation.STOP_WORKLOAD:
                if generation is not None and command_generation == int(generation):
                    raise PermissionError("stop command cannot stop the current desired generation")
            elif op == AgentOperation.INSPECT_WORKLOAD:
                if generation is not None and command_generation > int(generation):
                    raise PermissionError("inspect command targets a future workload generation")
            args = (self.node_id, row["workload_id"], command_generation)
            if op == AgentOperation.START_WORKLOAD:
                execution_payload = dict(payload)
                config = payload.get("config", {})
                secret_refs = config.get("secret_refs", {}) if isinstance(config, Mapping) else {}
                if secret_refs:
                    if not isinstance(scope, str) or self.secret_resolver is None:
                        raise RuntimeExecutionError(
                            "workload declares secret references but this node has no configured secret resolver"
                        )
                    secret_values = self.secret_resolver(scope, secret_refs)
                    if not isinstance(secret_values, Mapping) or set(secret_values) != set(secret_refs):
                        raise RuntimeExecutionError("secret resolver returned an incomplete environment mapping")
                    for env_name, secret_value in secret_values.items():
                        if (
                            not isinstance(secret_value, str)
                            or any(char in secret_value for char in ("\x00", "\r", "\n"))
                        ):
                            raise RuntimeExecutionError(
                                "resolved environment secrets must be single-line strings without NUL bytes"
                            )
                    execution_payload["secret_values"] = dict(secret_values)
                scoped_start = getattr(self.runtime, "start_scoped", None)
                if isinstance(scope, str) and callable(scoped_start):
                    scoped_start(self.node_id, scope, row["workload_id"], command_generation, execution_payload)
                else:
                    self.runtime.start(*args, execution_payload)
            elif op == AgentOperation.STOP_WORKLOAD:
                scoped_stop = getattr(self.runtime, "stop_scoped", None)
                if isinstance(scope, str) and callable(scoped_stop):
                    scoped_stop(self.node_id, scope, row["workload_id"], command_generation)
                else:
                    self.runtime.stop(*args)
            elif op == AgentOperation.RESTART_WORKLOAD:
                scoped_restart = getattr(self.runtime, "restart_scoped", None)
                if isinstance(scope, str) and callable(scoped_restart):
                    scoped_restart(self.node_id, scope, row["workload_id"], command_generation)
                else:
                    self.runtime.restart(*args)
            elif op == AgentOperation.INSPECT_WORKLOAD:
                scoped_inspect = getattr(self.runtime, "inspect_scoped", None)
                if isinstance(scope, str) and callable(scoped_inspect):
                    inspected = scoped_inspect(self.node_id, scope, row["workload_id"], command_generation)
                else:
                    inspected = self.runtime.inspect(*args)
                detail = json.dumps(inspected, sort_keys=True)[:2000]
        except _StorageCommandCompleted as result:
            status, detail = AcknowledgementStatus.SUCCEEDED, result.detail
        except PermissionError as exc:
            status, detail = AcknowledgementStatus.REJECTED, str(exc)
        except Exception as exc:
            status, detail = AcknowledgementStatus.FAILED, str(exc)[:2000]
        ack = AgentCommandAcknowledgement(
            command_id=row["command_id"], node_id=self.node_id,
            workload_id=row["workload_id"], workload_generation=int(row["workload_generation"]),
            controller_epoch=int(row["controller_epoch"]), status=status,
            acknowledged_at=now.astimezone(timezone.utc).isoformat(),
            correlation_id=row["correlation_id"], detail=detail,
        )
        self.inbox.acknowledge(ack, worker_id=worker_id)
        return AgentRunResult(row["command_id"], status, detail)

class NodeAgentService:
    """Supervised polling loop for commands, acknowledgements, and node heartbeats.

    The service is intentionally independent of a particular init system. A systemd,
    Windows Service, container supervisor, or test harness can own its lifecycle.
    A remote runtime uses a controller lease guard to fence command execution
    when controller authority expires. Already-running workloads are left alone:
    control-plane unavailability must not take healthy applications offline.
    """

    def __init__(
        self,
        *,
        agent: NodeAgent,
        heartbeat_sink: Callable[[NodeHeartbeat], Any],
        poll_interval_seconds: float = 2.0,
        heartbeat_interval_seconds: float = 15.0,
        batch_size: int = 32,
        capabilities: tuple[str, ...] = (),
        health_provider: Optional[Callable[[], Mapping[str, Any]]] = None,
        monotonic: Callable[[], float] = time.monotonic,
        on_error: Optional[Callable[[str, Exception], None]] = None,
        max_retry_seconds: float = 60.0,
        lease_guard: Optional[Callable[[], Any]] = None,
    ):
        intervals = (poll_interval_seconds, heartbeat_interval_seconds, max_retry_seconds)
        if any(
            not isinstance(value, (int, float)) or isinstance(value, bool)
            or not math.isfinite(value) or value <= 0
            for value in intervals
        ):
            raise ValueError("poll, heartbeat, and retry intervals must be finite and positive")
        if not callable(heartbeat_sink) or not callable(monotonic):
            raise ValueError("heartbeat_sink and monotonic must be callable")
        if health_provider is not None and not callable(health_provider):
            raise ValueError("health_provider must be callable")
        if on_error is not None and not callable(on_error):
            raise ValueError("on_error must be callable")
        if lease_guard is not None and not callable(lease_guard):
            raise ValueError("lease_guard must be callable")
        if not isinstance(batch_size, int) or isinstance(batch_size, bool) or batch_size < 1:
            raise ValueError("batch_size must be a positive integer")
        if not isinstance(capabilities, tuple) or any(
            not isinstance(item, str) or not item.strip() for item in capabilities
        ):
            raise ValueError("capabilities must be a tuple of non-empty strings")
        self.agent = agent
        self.heartbeat_sink = heartbeat_sink
        self.poll_interval_seconds = float(poll_interval_seconds)
        self.heartbeat_interval_seconds = float(heartbeat_interval_seconds)
        self.batch_size = batch_size
        self.capabilities = capabilities
        self.health_provider = health_provider or (lambda: {})
        self.monotonic = monotonic
        self.on_error = on_error
        self.max_retry_seconds = float(max_retry_seconds)
        self.lease_guard = lease_guard
        self._fenced = lease_guard is not None
        self._lease_error_reported = False
        self._last_heartbeat_success: Optional[float] = None
        self._next_heartbeat_attempt = 0.0
        self._heartbeat_failures = 0
        self._tick_lock = threading.Lock()
        self._heartbeat_lock = threading.Lock()
        self._stopped = threading.Event()
        self._active_stop_event = self._stopped

    @property
    def heartbeat_failures(self) -> int:
        return self._heartbeat_failures

    @property
    def is_fenced(self) -> bool:
        return self._fenced

    @property
    def last_heartbeat_success(self) -> Optional[float]:
        return self._last_heartbeat_success

    def _report(self, component: str, exc: Exception) -> None:
        if self.on_error is not None:
            try:
                self.on_error(component, exc)
            except Exception:
                # An observability callback must never terminate the node worker.
                return

    def tick(self) -> tuple[AgentRunResult, ...]:
        """Perform one command-poll cycle and a heartbeat when due."""
        if not self._tick_lock.acquire(blocking=False):
            return ()
        try:
            if self.lease_guard is not None:
                return self._tick_with_lease()
            try:
                results = self.agent.run_once(limit=self.batch_size)
            except Exception as exc:
                self._report("command-poll", exc)
                results = ()
            now = self.monotonic()
            if now >= self._next_heartbeat_attempt:
                try:
                    health = self.health_provider()
                    if not isinstance(health, Mapping):
                        raise ValueError("health provider must return a mapping")
                    self.agent.send_heartbeat(
                        self.heartbeat_sink,
                        capabilities=self.capabilities,
                        health=health,
                    )
                    self._last_heartbeat_success = now
                    self._heartbeat_failures = 0
                    self._next_heartbeat_attempt = now + self.heartbeat_interval_seconds
                except Exception as exc:
                    self._heartbeat_failures += 1
                    delay = min(
                        self.heartbeat_interval_seconds * (2 ** min(self._heartbeat_failures - 1, 30)),
                        self.max_retry_seconds,
                    )
                    self._next_heartbeat_attempt = now + delay
                    self._report("heartbeat", exc)
            return results
        finally:
            self._tick_lock.release()


    def _send_heartbeat_if_due(self) -> None:
        if not self._heartbeat_lock.acquire(blocking=False):
            return
        try:
            now = self.monotonic()
            if now < self._next_heartbeat_attempt:
                return
            try:
                health = self.health_provider()
                if not isinstance(health, Mapping):
                    raise ValueError("health provider must return a mapping")
                health = dict(health)
                health["controller_lease_valid"] = not self._fenced
                health["command_processing_fenced"] = self._fenced
                self.agent.send_heartbeat(
                    self.heartbeat_sink,
                    capabilities=self.capabilities,
                    health=health,
                )
                self._last_heartbeat_success = now
                self._heartbeat_failures = 0
                self._next_heartbeat_attempt = now + self.heartbeat_interval_seconds
            except Exception as exc:
                self._heartbeat_failures += 1
                delay = min(
                    self.heartbeat_interval_seconds * (2 ** min(self._heartbeat_failures - 1, 30)),
                    self.max_retry_seconds,
                )
                self._next_heartbeat_attempt = now + delay
                self._report("heartbeat", exc)
        finally:
            self._heartbeat_lock.release()

    def _tick_with_lease(self, *, heartbeat_inline: bool = True) -> tuple[AgentRunResult, ...]:
        """Renew controller authority and block new commands after lease expiry."""
        # On first startup no lease exists yet; the first heartbeat is how the
        # node obtains one. Avoid recording that expected bootstrap state as a
        # controller lease error. Existing leases are checked before command
        # execution and heartbeat I/O follows the command poll.
        guard_owner = getattr(self.lease_guard, "__self__", None)
        last_accepted = getattr(guard_owner, "last_accepted", None)
        if callable(last_accepted) and last_accepted() is None:
            if heartbeat_inline:
                self._send_heartbeat_if_due()
        try:
            self.lease_guard()
        except Exception as exc:
            self._fenced = True
            # An empty fence store is normal before the bootstrap heartbeat
            # obtains the first authenticated lease. All other lease failures
            # are reported once per outage, even if the worker starts fenced.
            bootstrap_without_fence = (
                callable(last_accepted) and last_accepted() is None
                and self._last_heartbeat_success is None
            )
            if not bootstrap_without_fence and not self._lease_error_reported:
                self._report("controller-lease", exc)
                self._lease_error_reported = True
            # A fenced node cannot process commands, but can still heartbeat
            # to acquire a fresh authenticated lease.
            if heartbeat_inline:
                self._send_heartbeat_if_due()
            return ()
        self._fenced = False
        self._lease_error_reported = False
        try:
            results = self.agent.run_once(limit=self.batch_size)
        except Exception as exc:
            self._report("command-poll", exc)
            results = ()

        if heartbeat_inline:
            self._send_heartbeat_if_due()
        return results

    def _heartbeat_forever(self, stop: threading.Event) -> None:
        while not stop.is_set():
            self._send_heartbeat_if_due()
            stop.wait(min(self.poll_interval_seconds, max(0.05, self.heartbeat_interval_seconds / 4)))

    def run_forever(self, stop_event: Optional[threading.Event] = None) -> None:
        """Run until the owner requests shutdown; errors do not kill the loop."""
        stop = stop_event or self._stopped
        self._active_stop_event = stop
        if self.lease_guard is not None:
            heartbeat_thread = threading.Thread(
                target=self._heartbeat_forever,
                args=(stop,),
                name="aegis-node-heartbeat",
                daemon=True,
            )
            heartbeat_thread.start()
            try:
                while not stop.is_set():
                    if self._tick_lock.acquire(blocking=False):
                        try:
                            self._tick_with_lease(heartbeat_inline=False)
                        finally:
                            self._tick_lock.release()
                    stop.wait(self.poll_interval_seconds)
            finally:
                heartbeat_thread.join(timeout=15)
            return
        while not stop.is_set():
            self.tick()
            stop.wait(self.poll_interval_seconds)

    def stop(self) -> None:
        """Request shutdown for a service running without an external stop event."""
        self._active_stop_event.set()
