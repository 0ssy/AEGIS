"""Build-to-deployment orchestration with verified remote OCI distribution.

Builds run on the configured local builder. Remote targets are supported only
when a verified artifact exporter and trusted-node distributor are configured;
desired state is not committed until the remote node confirms the image ID.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import Enum
import re
import hashlib
import math
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Callable, Mapping, Optional

from .agent_commands import AgentCommandInbox
from .builds import BuildRecord, BuildRequest, BuildService, BuildStatus
from .contracts import Ownership, ResourceRef
from .reconciliation_controller import (
    ReconciliationBatch, ReconciliationController, ReconciliationDecision,
)
from .state import DesiredState, ResourceState
from .state_store import SQLiteStateRepository, StateRevisionConflict
from .placement import WorkloadSpec
from .egress_proxy import ProjectEgressPolicy


class DeploymentError(RuntimeError):
    """Base error for the local application deployment boundary."""


class DeploymentConflictError(DeploymentError):
    """The requested generation conflicts with current desired state."""


class DeploymentStatus(str, Enum):
    BUILD_FAILED = "BUILD_FAILED"
    ARTIFACT_DISTRIBUTION_FAILED = "ARTIFACT_DISTRIBUTION_FAILED"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    DISPATCHED = "DISPATCHED"
    DISPATCH_PENDING = "DISPATCH_PENDING"
    NOOP = "NOOP"


@dataclass(frozen=True)
class DeploymentRequest:
    build: BuildRequest
    workload_id: str
    node_id: str
    generation: int
    config: Mapping[str, Any]
    readiness_probe: Optional[str] = None
    resource_contract_version: str = "1.0"
    instance_id: Optional[str] = None

    def __post_init__(self):
        if not isinstance(self.build, BuildRequest):
            raise ValueError("build must be a BuildRequest")
        if not isinstance(self.workload_id, str) or not self.workload_id.strip():
            raise ValueError("workload_id is required")
        if not isinstance(self.node_id, str) or not self.node_id.strip():
            raise ValueError("node_id is required")
        if self.instance_id is not None and (
            not isinstance(self.instance_id, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", self.instance_id)
        ):
            raise ValueError("instance_id must be a safe workload instance identifier")
        if (
            not isinstance(self.generation, int) or isinstance(self.generation, bool)
            or self.generation < 1
        ):
            raise ValueError("generation must be a positive integer")
        if not isinstance(self.config, Mapping):
            raise ValueError("config must be an object")
        if self.resource_contract_version != "1.0":
            raise ValueError("unsupported workload resource contract version")
        if self.readiness_probe is not None and (
            not isinstance(self.readiness_probe, str)
            or self.readiness_probe != "oci_healthcheck"
        ):
            raise ValueError("readiness_probe must be oci_healthcheck when provided")
        allowed = {
            "env", "cpu_millis", "memory_mb", "restart_policy",
            "working_directory", "network_mode", "ports", "secret_refs", "ephemeral_storage_mb", "volumes", "egress_policy",
        }
        config = dict(self.config)
        if not set(config).issubset(allowed):
            raise ValueError("config contains unsupported fields")
        if "env" in config and (
            not isinstance(config["env"], Mapping)
            or any(
                not isinstance(key, str) or not isinstance(value, str)
                for key, value in config["env"].items()
            )
        ):
            raise ValueError("config.env must map strings to strings")
        for key in ("cpu_millis", "memory_mb"):
            if key in config and (
                not isinstance(config[key], int)
                or isinstance(config[key], bool)
                or config[key] < 1
            ):
                raise ValueError(f"config.{key} must be a positive integer")
        if "ephemeral_storage_mb" in config and (
            not isinstance(config["ephemeral_storage_mb"], int)
            or isinstance(config["ephemeral_storage_mb"], bool)
            or config["ephemeral_storage_mb"] < 0
        ):
            raise ValueError("config.ephemeral_storage_mb must be a non-negative integer")
        if "restart_policy" in config and (
            not isinstance(config["restart_policy"], str)
            or config["restart_policy"] not in {"never", "on-failure", "always"}
        ):
            raise ValueError("config.restart_policy is not allow-listed")
        if "working_directory" in config and (
            not isinstance(config["working_directory"], str)
            or not config["working_directory"].startswith("/")
            or ".." in config["working_directory"].split("/")
        ):
            raise ValueError("config.working_directory must be an absolute normalized path")
        network_mode = config.get("network_mode", "isolated")
        if not isinstance(network_mode, str) or network_mode not in {"isolated", "project", "overlay"}:
            raise ValueError("config.network_mode must be isolated, project, or overlay")
        ports = config.get("ports", [])
        if not isinstance(ports, (list, tuple)) or len(ports) > 32:
            raise ValueError("config.ports must be a list of at most 32 port mappings")
        normalized_ports = []
        used_host_ports = set()
        for item in ports:
            if not isinstance(item, Mapping) or not set(item).issubset(
                {"container_port", "host_port", "protocol", "host_ip"}
            ) or not {"container_port", "host_port"}.issubset(item):
                raise ValueError("each config.ports item requires container_port and host_port")
            container_port = item["container_port"]
            host_port = item["host_port"]
            protocol = item.get("protocol", "tcp")
            host_ip = item.get("host_ip", "127.0.0.1")
            if not isinstance(host_ip, str) or host_ip not in {"127.0.0.1", "0.0.0.0"}:
                raise ValueError("config.ports host_ip must be 127.0.0.1 or 0.0.0.0")
            for field_name, value in (
                ("container_port", container_port), ("host_port", host_port)
            ):
                if (
                    not isinstance(value, int) or isinstance(value, bool)
                    or not 1 <= value <= 65535
                ):
                    raise ValueError(f"config.ports {field_name} must be between 1 and 65535")
            if not isinstance(protocol, str) or protocol not in {"tcp", "udp"}:
                raise ValueError("config.ports protocol must be tcp or udp")
            host_identity = (host_port, protocol)
            if host_identity in used_host_ports:
                raise ValueError("config.ports contains a duplicate host port/protocol mapping")
            used_host_ports.add(host_identity)
            normalized_ports.append({
                "container_port": container_port,
                "host_port": host_port,
                "protocol": protocol,
                "host_ip": host_ip,
            })
        if normalized_ports and network_mode not in {"project", "overlay"}:
            raise ValueError("config.ports requires project or overlay networking")
        volume_mounts = config.get("volumes", [])
        if not isinstance(volume_mounts, (list, tuple)) or len(volume_mounts) > 16:
            raise ValueError("config.volumes must be a list of at most 16 volume mounts")
        normalized_volumes = []
        mount_paths = []
        volume_ids = set()
        for item in volume_mounts:
            if (
                not isinstance(item, Mapping)
                or not {"volume_id", "mount_path"}.issubset(item)
                or not set(item).issubset({"volume_id", "mount_path", "read_only"})
            ):
                raise ValueError("each config.volumes item requires volume_id and mount_path")
            volume_id = item["volume_id"]
            mount_path = item["mount_path"]
            read_only = item.get("read_only", False)
            if (
                not isinstance(volume_id, str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", volume_id)
            ):
                raise ValueError("config.volumes volume_id is invalid")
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
                raise ValueError("config.volumes mount_path must be an absolute normalized non-root path")
            if not isinstance(read_only, bool):
                raise ValueError("config.volumes read_only must be a boolean")
            if any(
                mount_path == previous
                or mount_path.startswith(previous + "/")
                or previous.startswith(mount_path + "/")
                for previous in mount_paths
            ):
                raise ValueError("config.volumes mount paths must not overlap")
            mount_paths.append(mount_path)
            normalized_volumes.append({
                "volume_id": volume_id,
                "mount_path": mount_path,
                "read_only": read_only,
            })
        secret_refs = config.get("secret_refs", {})
        if not isinstance(secret_refs, Mapping):
            raise ValueError("config.secret_refs must map environment names to secret references")
        normalized_secret_refs = {}
        for env_name, reference in secret_refs.items():
            if not isinstance(env_name, str) or not re.fullmatch(
                r"[A-Za-z_][A-Za-z0-9_]*", env_name
            ):
                raise ValueError("config.secret_refs contains an invalid environment name")
            if env_name in config.get("env", {}):
                raise ValueError("an environment name cannot have both a plaintext value and a secret reference")
            if (
                not isinstance(reference, Mapping)
                or set(reference) != {"secret_id", "version"}
                or not isinstance(reference.get("secret_id"), str)
                or not reference["secret_id"].strip()
                or len(reference["secret_id"]) > 128
                or not isinstance(reference.get("version"), int)
                or isinstance(reference.get("version"), bool)
                or reference["version"] < 1
            ):
                raise ValueError("each secret reference requires secret_id and positive version")
            normalized_secret_refs[env_name] = {
                "secret_id": reference["secret_id"],
                "version": reference["version"],
            }
        # Persist explicit defaults so desired and observed runtime specs compare
        # deterministically during reconciliation.
        normalized = {
            "cpu_millis": config.get("cpu_millis", 1000),
            "memory_mb": config.get("memory_mb", 512),
            "restart_policy": config.get("restart_policy", "never"),
            "env": dict(config.get("env", {})),
            "network_mode": network_mode,
            "ports": normalized_ports,
        }
        if "egress_policy" in config:
            if network_mode != "overlay":
                raise ValueError("config.egress_policy requires overlay networking")
            policy = ProjectEgressPolicy.from_config(self.build.scope, config["egress_policy"])
            reserved_proxy_names = {
                "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
                "NO_PROXY", "no_proxy",
            }
            if reserved_proxy_names.intersection(normalized_secret_refs) or reserved_proxy_names.intersection(config.get("env", {})):
                raise ValueError("egress proxy environment names are reserved by AEGIS")
            normalized["egress_policy"] = policy.to_config()
        if normalized_secret_refs:
            normalized["secret_refs"] = normalized_secret_refs
        if normalized_volumes:
            normalized["volumes"] = normalized_volumes
        if "ephemeral_storage_mb" in config:
            normalized["ephemeral_storage_mb"] = config["ephemeral_storage_mb"]
        if "working_directory" in config:
            normalized["working_directory"] = config["working_directory"]
        object.__setattr__(self, "config", normalized)


@dataclass(frozen=True)
class DeploymentResult:
    build: BuildRecord
    status: DeploymentStatus
    desired_revision: Optional[int]
    decision: Optional[ReconciliationDecision]
    deliveries: tuple[Any, ...] = ()
    reason: Optional[str] = None
    target_node_id: Optional[str] = None


class DeploymentService:
    """Build an immutable image, update desired state, and enqueue local execution."""

    def __init__(
        self,
        *,
        build_service: BuildService,
        repository: SQLiteStateRepository,
        reconciliation: ReconciliationController,
        local_node_id: str,
        current_controller: Callable[[], tuple[str, int]],
        inbox_for_node: Callable[[str], AgentCommandInbox],
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        max_state_retries: int = 3,
        secret_validator: Optional[Callable[[str, Mapping[str, Any]], None]] = None,
        artifact_exporter: Optional[Callable[[str, str], Mapping[str, Any]]] = None,
        artifact_distributor: Optional[Callable[[str, str, str], Any]] = None,
        artifact_workspace_dir: Optional[str] = None,
        artifact_workspace_max_age_seconds: int = 3600,
        overlay_network_provider: Any = None,
        volume_provider: Any = None,
        artifact_distribution_available: Optional[Callable[[], bool]] = None,
        placement_scheduler: Any = None,
        egress_proxy_provider: Any = None,
    ):
        if not isinstance(local_node_id, str) or not local_node_id.strip():
            raise ValueError("local_node_id is required")
        if (
            not callable(current_controller) or not callable(inbox_for_node)
            or not callable(clock)
        ):
            raise ValueError("controller, node-inbox, and clock providers must be callable")
        if (
            not isinstance(max_state_retries, int) or isinstance(max_state_retries, bool)
            or max_state_retries < 1
        ):
            raise ValueError("max_state_retries must be a positive integer")
        self.build_service = build_service
        self.repository = repository
        self.reconciliation = reconciliation
        self.local_node_id = local_node_id
        self.current_controller = current_controller
        self.inbox_for_node = inbox_for_node
        self.clock = clock
        if (
            not isinstance(artifact_workspace_max_age_seconds, int)
            or isinstance(artifact_workspace_max_age_seconds, bool)
            or artifact_workspace_max_age_seconds < 1
        ):
            raise ValueError("artifact_workspace_max_age_seconds must be positive")
        self.artifact_workspace_max_age_seconds = artifact_workspace_max_age_seconds
        self.artifact_workspace_dir = None
        if artifact_workspace_dir is not None:
            workspace = Path(artifact_workspace_dir).expanduser()
            if workspace.is_symlink():
                raise ValueError("artifact workspace must not be a symbolic link")
            workspace.mkdir(parents=True, exist_ok=True, mode=0o700)
            workspace = workspace.resolve(strict=True)
            try:
                os.chmod(workspace, 0o700)
            except OSError:
                pass
            self.artifact_workspace_dir = str(workspace)
            self.cleanup_stale_artifact_exports()
        if secret_validator is not None and not callable(secret_validator):
            raise ValueError("secret_validator must be callable")
        self.max_state_retries = max_state_retries
        self.secret_validator = secret_validator
        if artifact_exporter is not None and not callable(artifact_exporter):
            raise ValueError("artifact_exporter must be callable")
        if artifact_distributor is not None and not callable(artifact_distributor):
            raise ValueError("artifact_distributor must be callable")
        if artifact_distribution_available is not None and not callable(artifact_distribution_available):
            raise ValueError("artifact_distribution_available must be callable")
        self.artifact_exporter = artifact_exporter
        self.artifact_distributor = artifact_distributor
        self.overlay_network_provider = overlay_network_provider
        self.volume_provider = volume_provider
        self.artifact_distribution_available = artifact_distribution_available
        self.placement_scheduler = placement_scheduler
        if egress_proxy_provider is not None and not callable(getattr(egress_proxy_provider, "ensure_project_proxy", None)):
            raise ValueError("egress_proxy_provider must expose ensure_project_proxy")
        self.egress_proxy_provider = egress_proxy_provider

    def cleanup_stale_artifact_exports(self) -> tuple[str, ...]:
        """Remove only old private transfer workspaces after controller restart."""
        if self.artifact_workspace_dir is None:
            return ()
        now = self.clock()
        if not isinstance(now, datetime) or now.tzinfo is None:
            raise ValueError("deployment clock must return a timezone-aware datetime")
        cutoff = now.timestamp() - self.artifact_workspace_max_age_seconds
        root = Path(self.artifact_workspace_dir)
        removed = []
        for candidate in root.glob("aegis-artifact-transfer-*"):
            try:
                if candidate.is_symlink() or not candidate.is_dir():
                    continue
                metadata = candidate.stat(follow_symlinks=False)
                if metadata.st_mtime > cutoff:
                    continue
                shutil.rmtree(candidate)
                removed.append(candidate.name)
            except FileNotFoundError:
                continue
        return tuple(removed)

    def deploy(self, request: DeploymentRequest, *, prebuilt_build: Optional[BuildRecord] = None) -> DeploymentResult:
        if request.build.scope != request.build.scope.strip():
            raise ValueError("build scope must not contain surrounding whitespace")
        if request.config.get("network_mode") == "overlay":
            if self.overlay_network_provider is None:
                raise DeploymentError("overlay network provider is unavailable")
            try:
                self.overlay_network_provider.ensure_project_network(request.build.scope)
            except Exception as exc:
                raise DeploymentError("project overlay network could not be provisioned") from exc
        egress_proxy_endpoint = None
        if "egress_policy" in request.config:
            if self.egress_proxy_provider is None:
                raise DeploymentError("project egress policy is configured but no egress proxy provider is available")
            policy = ProjectEgressPolicy.from_config(
                request.build.scope, request.config["egress_policy"]
            )
            try:
                egress_proxy_endpoint = self.egress_proxy_provider.ensure_project_proxy(
                    request.build.scope, policy
                )
            except Exception as exc:
                raise DeploymentError("default-deny project egress proxy could not be provisioned") from exc
            if (
                not isinstance(egress_proxy_endpoint, str)
                or not egress_proxy_endpoint.startswith("http://")
                or any(char in egress_proxy_endpoint for char in ("\\r", "\\n", "\\x00"))
            ):
                raise DeploymentError("egress proxy provider returned an invalid endpoint")
        self._validate_generation(request)
        controller_id, controller_epoch = self.current_controller()
        if (
            not isinstance(controller_id, str) or not controller_id.strip()
            or not isinstance(controller_epoch, int) or isinstance(controller_epoch, bool)
            or controller_epoch < 1
        ):
            raise DeploymentError("deployment requires a valid active controller identity and epoch")
        secret_refs = request.config.get("secret_refs", {})
        if secret_refs:
            if self.secret_validator is None:
                raise DeploymentError(
                    "deployment references project secrets but no secret store is configured"
                )
            try:
                self.secret_validator(request.build.scope, secret_refs)
            except Exception as exc:
                raise DeploymentError(
                    "deployment references a missing or unavailable project secret version"
                ) from exc
        volume_node_id = self._volume_affinity(request)
        target_node_id, placement_key, new_reservation = self._select_target_node(
            request, forced_node_id=volume_node_id
        )
        remote_request = target_node_id != self.local_node_id
        if remote_request and (
            self.artifact_exporter is None or self.artifact_distributor is None
            or (
                self.artifact_distribution_available is not None
                and not self.artifact_distribution_available()
            )
        ):
            raise DeploymentError(
                "remote nodes require configured OCI artifact export and trusted-node distribution"
            )
        remote_target = target_node_id != self.local_node_id
        build = self.build_service.build(request.build) if prebuilt_build is None else prebuilt_build
        if prebuilt_build is not None and (
            prebuilt_build.scope != request.build.scope
            or prebuilt_build.status != BuildStatus.SUCCEEDED
            or not prebuilt_build.artifact_id
        ):
            raise DeploymentError("prebuilt artifact is not a successful build for this scope")
        if build.status != BuildStatus.SUCCEEDED or not build.artifact_id:
            if new_reservation and placement_key and self.placement_scheduler is not None:
                self.placement_scheduler.release(placement_key)
            return DeploymentResult(
                build=build, status=DeploymentStatus.BUILD_FAILED,
                desired_revision=None, decision=None,
                reason=build.error or "build did not succeed",
                target_node_id=target_node_id,
            )
        if remote_target:
            try:
                with tempfile.TemporaryDirectory(
                    prefix="aegis-artifact-transfer-", dir=self.artifact_workspace_dir
                ) as directory:
                    archive_path = str(Path(directory) / "artifact.tar")
                    archive = self.artifact_exporter(build.artifact_id, archive_path)
                    if (
                        not isinstance(archive, Mapping)
                        or archive.get("artifact_id") != build.artifact_id
                        or archive.get("archive_path") != archive_path
                        or not isinstance(archive.get("size_bytes"), int)
                        or isinstance(archive.get("size_bytes"), bool)
                        or archive["size_bytes"] < 1
                        or not isinstance(archive.get("archive_sha256"), str)
                        or not re.fullmatch(r"[0-9a-f]{64}", archive["archive_sha256"])
                    ):
                        raise DeploymentError("artifact exporter returned an invalid archive record")
                    archive_file = Path(archive_path)
                    if archive_file.is_symlink() or not archive_file.is_file():
                        raise DeploymentError("artifact exporter did not create a regular archive")
                    if archive_file.stat().st_size != archive["size_bytes"]:
                        raise DeploymentError("artifact archive size does not match exporter metadata")
                    archive_digest = hashlib.sha256()
                    with archive_file.open("rb") as handle:
                        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                            archive_digest.update(chunk)
                    if archive_digest.hexdigest() != archive["archive_sha256"]:
                        raise DeploymentError("artifact archive checksum does not match exporter metadata")
                    receipt = self.artifact_distributor(
                        target_node_id, build.artifact_id, archive_path,
                    )
                    if (
                        getattr(receipt, "imported", False) is not True
                        or getattr(receipt, "node_id", None) != target_node_id
                        or getattr(receipt, "artifact_id", None) != build.artifact_id
                    ):
                        raise DeploymentError("remote node did not confirm the expected immutable artifact")
            except Exception as exc:
                if new_reservation and placement_key and self.placement_scheduler is not None:
                    self.placement_scheduler.release(placement_key)
                return DeploymentResult(
                    build=build,
                    status=DeploymentStatus.ARTIFACT_DISTRIBUTION_FAILED,
                    desired_revision=None,
                    decision=None,
                    reason=f"remote artifact distribution failed: {str(exc)[:500]}",
                    target_node_id=target_node_id,
                )
        resource = self._resource_ref(request, node_id=target_node_id)
        runtime_config = {
            key: value for key, value in request.config.items()
            if key != "egress_policy"
        }
        if egress_proxy_endpoint is not None:
            environment = dict(runtime_config.get("env", {}))
            reserved_proxy_names = {
                "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
                "NO_PROXY", "no_proxy",
            }
            if reserved_proxy_names.intersection(environment):
                raise DeploymentError(
                    "proxy environment variables are managed by AEGIS egress policy"
                )
            environment.update({
                "HTTP_PROXY": egress_proxy_endpoint,
                "HTTPS_PROXY": egress_proxy_endpoint,
                "NO_PROXY": "localhost,127.0.0.1,::1",
            })
            runtime_config["env"] = environment
        spec: dict[str, Any] = {
            "generation": request.generation,
            "runtime": "oci",
            "resource_contract_version": request.resource_contract_version,
            "artifact_id": build.artifact_id,
            "config": runtime_config,
        }
        if request.readiness_probe is not None:
            spec["readiness_probe"] = request.readiness_probe
        try:
            desired_revision = self._upsert_desired(
                request.build.scope, ResourceState(resource, spec)
            )
        except Exception:
            if new_reservation and placement_key and self.placement_scheduler is not None:
                self.placement_scheduler.release(placement_key)
            raise
        if placement_key and self.placement_scheduler is not None:
            committed_spec = WorkloadSpec(
                workload_id=placement_key,
                cpu_cores=max(1, math.ceil(request.config.get("cpu_millis", 1000) / 1000)),
                memory_mb=request.config.get("memory_mb", 512),
                ephemeral_storage_mb=request.config.get("ephemeral_storage_mb", 0),
                runtimes=("oci",),
                contract_version=request.resource_contract_version,
            )
            try:
                self.placement_scheduler.commit_reservation(
                    committed_spec, target_node_id
                )
            except (KeyError, RuntimeError):
                # The desired state remains durable; an offline node is not
                # silently rescheduled. Its desired state stays pending.
                pass
        batch = self.reconciliation.plan(
            request.build.scope,
            controller_id=controller_id,
            controller_epoch=controller_epoch,
        )
        decision = next(
            (item for item in batch.decisions if item.resource_id == self._instance_id(request)),
            None,
        )
        if decision is None:
            return DeploymentResult(
                build, DeploymentStatus.NOOP, desired_revision, None,
                reason="no workload reconciliation decision was produced",
                target_node_id=target_node_id,
            )
        if decision.action == "NOOP":
            return DeploymentResult(
                build, DeploymentStatus.NOOP, desired_revision, decision,
                reason=decision.reason,
                target_node_id=target_node_id,
            )
        if not decision.authorized or decision.command is None:
            return DeploymentResult(
                build, DeploymentStatus.POLICY_BLOCKED, desired_revision, decision,
                reason=decision.reason,
                target_node_id=target_node_id,
            )
        target_batch = replace(batch, decisions=(decision,))
        deliveries = self.reconciliation.enqueue(
            target_batch,
            inbox_for_node=self.inbox_for_node,
            current_controller_id=controller_id,
            current_controller_epoch=controller_epoch,
            current_controller=self.current_controller,
        )
        delivered = bool(deliveries) and all(
            item.status == "DELIVERED" for item in deliveries
        )
        return DeploymentResult(
            build=build,
            status=DeploymentStatus.DISPATCHED if delivered else DeploymentStatus.DISPATCH_PENDING,
            desired_revision=desired_revision,
            decision=decision,
            deliveries=deliveries,
            reason=None if delivered else "deployment command remains in the durable outbox",
            target_node_id=target_node_id,
        )


    def remove_workload(
        self, scope: str, instance_id: str, *,
        expected_generation: int, expected_node_id: str,
    ) -> tuple[Any, ...]:
        """Remove one exact workload instance and enqueue its stop when reachable."""
        if not isinstance(scope, str) or not scope.strip():
            raise ValueError("scope is required")
        if not isinstance(instance_id, str) or not instance_id.strip():
            raise ValueError("instance_id is required")
        if not isinstance(expected_generation, int) or isinstance(expected_generation, bool) or expected_generation < 1:
            raise ValueError("expected_generation must be a positive integer")
        if not isinstance(expected_node_id, str) or not expected_node_id.strip():
            raise ValueError("expected_node_id is required")
        snapshot = self.repository.load_snapshot(scope)
        desired = next((item for item in snapshot.desired.resources
                        if item.resource.resource_id == instance_id
                        and item.resource.provider == "local"
                        and item.resource.resource_type == "workload"), None)
        actual = next((item for item in snapshot.actual.resources
                       if item.resource.resource_id == instance_id
                       and item.resource.provider == "local"
                       and item.resource.resource_type == "workload"), None)
        current = desired or actual
        if current is None:
            if self.placement_scheduler is not None:
                self.placement_scheduler.release(f"{scope}:{instance_id}")
            return ()
        for item in (desired, actual):
            if item is None:
                continue
            if item.resource.ownership != Ownership.AEGIS:
                raise DeploymentConflictError("only AEGIS-managed workload instances can be removed")
            if item.resource.metadata.get("node_id") != expected_node_id:
                raise DeploymentConflictError("workload instance node identity changed")
            if item.spec.get("generation") != expected_generation:
                raise DeploymentConflictError("workload instance generation changed")
        if desired is not None:
            resources = tuple(
                item for item in snapshot.desired.resources
                if item.resource.resource_id != instance_id
            )
            now = self.clock()
            if now.tzinfo is None:
                raise ValueError("deployment clock must be timezone-aware")
            self.repository.replace_desired(
                DesiredState(
                    resources=resources, scope=scope,
                    observed_at=now.astimezone(timezone.utc).isoformat(),
                ),
                expected_revision=snapshot.revision.desired_revision,
            )
        if actual is None:
            if self.placement_scheduler is not None:
                self.placement_scheduler.release(f"{scope}:{instance_id}")
            return ()
        controller_id, controller_epoch = self.current_controller()
        batch = self.reconciliation.plan(
            scope, controller_id=controller_id, controller_epoch=controller_epoch,
        )
        decision = next((item for item in batch.decisions
                         if item.resource_id == instance_id), None)
        if decision is None or decision.action == "NOOP" or not decision.authorized or decision.command is None:
            return ()
        deliveries = self.reconciliation.enqueue(
            replace(batch, decisions=(decision,)),
            inbox_for_node=self.inbox_for_node,
            current_controller_id=controller_id,
            current_controller_epoch=controller_epoch,
            current_controller=self.current_controller,
        )
        if self.placement_scheduler is not None and deliveries:
            self.placement_scheduler.release(f"{scope}:{instance_id}")
        return tuple(deliveries)

    def _volume_affinity(self, request: DeploymentRequest) -> Optional[str]:
        mounts = request.config.get("volumes", ())
        if not mounts:
            return None
        if self.volume_provider is None:
            raise DeploymentError("persistent volume provider is not configured")
        nodes = set()
        for mount in mounts:
            try:
                volume = self.volume_provider.get_volume(
                    request.build.scope, mount["volume_id"]
                )
            except Exception as exc:
                raise DeploymentError(
                    f"persistent volume {mount['volume_id']!r} is unavailable in this project"
                ) from exc
            attached_to = getattr(volume, "attached_to", None)
            attached_generation = getattr(volume, "attached_generation", None)
            if attached_to not in (None, request.workload_id) or (
                attached_to == request.workload_id
                and attached_generation not in (None, request.generation)
            ):
                raise DeploymentError(
                    f"persistent volume {mount['volume_id']!r} is attached to another workload generation"
                )
            nodes.add(getattr(volume, "node_id", None))
        if len(nodes) != 1 or not isinstance(next(iter(nodes)), str):
            raise DeploymentError("all persistent volumes for a workload must belong to one node")
        node_id = next(iter(nodes))
        if node_id != self.local_node_id:
            raise DeploymentError(
                "this control plane can only deploy volumes managed by its local node provider"
            )
        if request.node_id not in {"auto", node_id}:
            raise DeploymentError("persistent volume node affinity conflicts with the requested node")
        return node_id

    def _select_target_node(
        self, request: DeploymentRequest, *, forced_node_id: Optional[str] = None,
    ) -> tuple[str, Optional[str], bool]:
        scope = request.build.scope
        instance_id = self._instance_id(request)
        workload_key = f"{scope}:{instance_id}"
        existing_snapshot = self.repository.load_snapshot(scope)
        existing = next(
            (item for item in existing_snapshot.desired.resources
             if item.resource.resource_id == instance_id
             and item.resource.resource_type == "workload"
             and item.resource.provider == "local"),
            None,
        )
        existing_node = (
            existing.resource.metadata.get("node_id") if existing is not None else None
        )
        if forced_node_id is not None:
            if existing_node is not None and existing_node != forced_node_id:
                raise DeploymentError(
                    "persistent volume node affinity conflicts with the existing workload node"
                )
            if request.node_id not in {"auto", forced_node_id}:
                raise DeploymentError("requested node conflicts with persistent volume affinity")
            if self.placement_scheduler is not None:
                config = request.config
                workload = WorkloadSpec(
                    workload_id=workload_key,
                    cpu_cores=max(1, math.ceil(config.get("cpu_millis", 1000) / 1000)),
                    memory_mb=config.get("memory_mb", 512),
                    ephemeral_storage_mb=config.get("ephemeral_storage_mb", 0),
                    runtimes=("oci",),
                )
                self._restore_placement_reservations()
                try:
                    self.placement_scheduler.reserve(workload, forced_node_id)
                except (KeyError, RuntimeError) as exc:
                    raise DeploymentError(
                        "persistent volume node is not eligible for this workload"
                    ) from exc
                return forced_node_id, workload_key, existing_node is None
            return forced_node_id, None, False
        if (
            isinstance(existing_node, str) and existing_node.strip()
            and request.node_id != "auto" and request.node_id != existing_node
        ):
            raise DeploymentError(
                "moving an existing workload between nodes requires verified stop and fencing; automatic migration is disabled"
            )
        if request.node_id != "auto":
            return request.node_id, None, False
        if existing_node == self.local_node_id:
            return self.local_node_id, None, False
        scheduler = self.placement_scheduler
        if scheduler is None:
            raise DeploymentError("automatic placement requires an attached trusted node fleet")
        config = request.config
        workload = WorkloadSpec(
            workload_id=workload_key,
            cpu_cores=max(1, math.ceil(config.get("cpu_millis", 1000) / 1000)),
            memory_mb=config.get("memory_mb", 512),
            ephemeral_storage_mb=config.get("ephemeral_storage_mb", 0),
            runtimes=("oci",),
        )
        self._restore_placement_reservations()
        if isinstance(existing_node, str) and existing_node.strip():
            try:
                scheduler.reserve(workload, existing_node)
            except (KeyError, RuntimeError) as exc:
                raise DeploymentError(
                    "existing workload node is not eligible; automatic node-loss failover is disabled"
                ) from exc
            return existing_node, workload_key, False
        try:
            decision = scheduler.placement(workload)
        except RuntimeError as exc:
            raise DeploymentError(
                f"no trusted ONLINE node has enough capacity for workload {request.workload_id!r}"
            ) from exc
        return decision.node_id, workload_key, True

    def _restore_placement_reservations(self) -> None:
        scheduler = self.placement_scheduler
        if scheduler is None:
            return
        for scope in self.repository.list_scopes():
            snapshot = self.repository.load_snapshot(scope)
            for item in snapshot.desired.resources:
                resource = item.resource
                if resource.provider != "local" or resource.resource_type != "workload":
                    continue
                node_id = resource.metadata.get("node_id")
                config = item.spec.get("config", {})
                if not isinstance(node_id, str) or not isinstance(config, Mapping):
                    continue
                try:
                    workload = WorkloadSpec(
                        workload_id=f"{scope}:{resource.resource_id}",
                        cpu_cores=max(1, math.ceil(config.get("cpu_millis", 1000) / 1000)),
                        memory_mb=config.get("memory_mb", 512),
                        ephemeral_storage_mb=config.get("ephemeral_storage_mb", 0),
                        runtimes=(item.spec.get("runtime", "oci"),),
                    )
                    scheduler.reserve(workload, node_id)
                except (KeyError, RuntimeError, TypeError, ValueError):
                    # Offline/untrusted nodes or malformed legacy resource
                    # declarations cannot reserve capacity.
                    continue

    def _validate_generation(self, request: DeploymentRequest) -> None:
        snapshot = self.repository.load_snapshot(request.build.scope)
        all_resources = snapshot.desired.resources + snapshot.actual.resources
        for item in all_resources:
            if (
                item.resource.resource_id == self._instance_id(request)
                and not (
                    item.resource.provider == "local"
                    and item.resource.resource_type == "workload"
                )
            ):
                raise DeploymentConflictError(
                    "workload_id collides with another resource identity in this project"
                )
            if (
                item.resource.resource_id == self._instance_id(request)
                and item.resource.provider == "local"
                and item.resource.resource_type == "workload"
                and item.resource.ownership != Ownership.AEGIS
            ):
                raise DeploymentConflictError(
                    "deployment service cannot take ownership of external or adopted resources"
                )
        desired_item = next(
            (item for item in snapshot.desired.resources
             if self._same_identity(item.resource, self._resource_ref(request))),
            None,
        )
        actual_item = next(
            (item for item in snapshot.actual.resources
             if self._same_identity(item.resource, self._resource_ref(request))),
            None,
        )
        desired_generation = None
        if desired_item is not None:
            desired_generation = desired_item.spec.get("generation")
            if not isinstance(desired_generation, int) or isinstance(desired_generation, bool):
                raise DeploymentConflictError("existing desired workload has an invalid generation")
            if request.generation < desired_generation:
                raise DeploymentConflictError("deployment generation cannot move backwards")
            if request.generation == desired_generation and (
                dict(desired_item.spec.get("config", {})) != dict(request.config)
                or desired_item.spec.get("readiness_probe") != request.readiness_probe
            ):
                raise DeploymentConflictError(
                    "changing a workload specification requires a higher generation"
                )
        if actual_item is not None:
            actual_generation = actual_item.spec.get("generation")
            if not isinstance(actual_generation, int) or isinstance(actual_generation, bool):
                raise DeploymentConflictError("observed workload has an invalid generation")
            if request.generation < actual_generation:
                raise DeploymentConflictError("deployment generation cannot move backwards")
            if request.generation == actual_generation and (
                desired_generation is None or desired_generation != request.generation
            ):
                raise DeploymentConflictError(
                    "deployment generation must exceed an observed generation without matching desired state"
                )

    @staticmethod
    def _instance_id(request: DeploymentRequest) -> str:
        return request.instance_id or request.workload_id

    @staticmethod
    def _resource_ref(
        request: DeploymentRequest, *, node_id: Optional[str] = None,
    ) -> ResourceRef:
        return ResourceRef(
            resource_id=DeploymentService._instance_id(request),
            resource_type="workload",
            provider="local",
            ownership=Ownership.AEGIS,
            metadata={
                "node_id": node_id or request.node_id,
                "logical_workload_id": request.workload_id,
            },
        )

    def _upsert_desired(self, scope: str, resource_state: ResourceState) -> int:
        for attempt in range(self.max_state_retries):
            snapshot = self.repository.load_snapshot(scope)
            existing = next(
                (
                    item for item in snapshot.desired.resources
                    if self._same_identity(item.resource, resource_state.resource)
                ),
                None,
            )
            if existing is not None:
                old_generation = existing.spec.get("generation")
                new_generation = resource_state.spec.get("generation")
                if not isinstance(old_generation, int) or isinstance(old_generation, bool):
                    raise DeploymentConflictError("existing desired workload has an invalid generation")
                if new_generation < old_generation:
                    raise DeploymentConflictError("deployment generation cannot move backwards")
                if new_generation == old_generation and dict(existing.spec) != dict(resource_state.spec):
                    raise DeploymentConflictError(
                        "changing a workload specification requires a higher generation"
                    )
                if new_generation == old_generation:
                    return snapshot.revision.desired_revision
            resources = tuple(
                item for item in snapshot.desired.resources
                if not self._same_identity(item.resource, resource_state.resource)
            ) + (resource_state,)
            now = self.clock()
            if now.tzinfo is None:
                raise ValueError("deployment clock must be timezone-aware")
            state = DesiredState(
                resources=resources, scope=scope,
                observed_at=now.astimezone(timezone.utc).isoformat(),
            )
            try:
                return self.repository.replace_desired(
                    state, expected_revision=snapshot.revision.desired_revision
                )
            except StateRevisionConflict:
                if attempt + 1 >= self.max_state_retries:
                    raise
        raise StateRevisionConflict("desired-state update retries exhausted")

    @staticmethod
    def _same_identity(left: ResourceRef, right: ResourceRef) -> bool:
        return (
            left.provider == right.provider
            and left.resource_type == right.resource_type
            and left.resource_id == right.resource_id
        )
