"""Local build-to-deployment orchestration for AEGIS workloads.

This service deliberately targets the node that shares the local OCI daemon
with the build executor. Remote image distribution is a separate capability.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Mapping, Optional

from .agent_commands import AgentCommandInbox
from .builds import BuildRecord, BuildRequest, BuildService, BuildStatus
from .contracts import Ownership, ResourceRef
from .reconciliation_controller import (
    ReconciliationBatch, ReconciliationController, ReconciliationDecision,
)
from .state import DesiredState, ResourceState
from .state_store import SQLiteStateRepository, StateRevisionConflict


class DeploymentError(RuntimeError):
    """Base error for the local application deployment boundary."""


class DeploymentConflictError(DeploymentError):
    """The requested generation conflicts with current desired state."""


class DeploymentStatus(str, Enum):
    BUILD_FAILED = "BUILD_FAILED"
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

    def __post_init__(self):
        if not isinstance(self.build, BuildRequest):
            raise ValueError("build must be a BuildRequest")
        if not isinstance(self.workload_id, str) or not self.workload_id.strip():
            raise ValueError("workload_id is required")
        if not isinstance(self.node_id, str) or not self.node_id.strip():
            raise ValueError("node_id is required")
        if (
            not isinstance(self.generation, int) or isinstance(self.generation, bool)
            or self.generation < 1
        ):
            raise ValueError("generation must be a positive integer")
        if not isinstance(self.config, Mapping):
            raise ValueError("config must be an object")
        if self.readiness_probe is not None and (
            not isinstance(self.readiness_probe, str)
            or self.readiness_probe != "oci_healthcheck"
        ):
            raise ValueError("readiness_probe must be oci_healthcheck when provided")
        allowed = {
            "env", "cpu_millis", "memory_mb", "restart_policy", "working_directory",
        }
        if not set(self.config).issubset(allowed):
            raise ValueError("config contains unsupported fields")
        if "env" in self.config and (
            not isinstance(self.config["env"], Mapping)
            or any(
                not isinstance(key, str) or not isinstance(value, str)
                for key, value in self.config["env"].items()
            )
        ):
            raise ValueError("config.env must map strings to strings")
        for key in ("cpu_millis", "memory_mb"):
            if key in self.config and (
                not isinstance(self.config[key], int)
                or isinstance(self.config[key], bool)
                or self.config[key] < 1
            ):
                raise ValueError(f"config.{key} must be a positive integer")
        if "restart_policy" in self.config and (
            not isinstance(self.config["restart_policy"], str)
            or self.config["restart_policy"] not in {"never", "on-failure", "always"}
        ):
            raise ValueError("config.restart_policy is not allow-listed")
        if "working_directory" in self.config and (
            not isinstance(self.config["working_directory"], str)
            or not self.config["working_directory"].startswith("/")
        ):
            raise ValueError("config.working_directory must be an absolute path")


@dataclass(frozen=True)
class DeploymentResult:
    build: BuildRecord
    status: DeploymentStatus
    desired_revision: Optional[int]
    decision: Optional[ReconciliationDecision]
    deliveries: tuple[Any, ...] = ()
    reason: Optional[str] = None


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
        self.max_state_retries = max_state_retries

    def deploy(self, request: DeploymentRequest) -> DeploymentResult:
        if request.build.scope != request.build.scope.strip():
            raise ValueError("build scope must not contain surrounding whitespace")
        if request.node_id != self.local_node_id:
            raise DeploymentError(
                "local build artifacts cannot be deployed to remote nodes until artifact distribution is implemented"
            )
        self._validate_generation(request)
        controller_id, controller_epoch = self.current_controller()
        if (
            not isinstance(controller_id, str) or not controller_id.strip()
            or not isinstance(controller_epoch, int) or isinstance(controller_epoch, bool)
            or controller_epoch < 1
        ):
            raise DeploymentError("deployment requires a valid active controller identity and epoch")
        build = self.build_service.build(request.build)
        if build.status != BuildStatus.SUCCEEDED or not build.artifact_id:
            return DeploymentResult(
                build=build, status=DeploymentStatus.BUILD_FAILED,
                desired_revision=None, decision=None, reason=build.error or "build did not succeed",
            )
        resource = ResourceRef(
            resource_id=request.workload_id,
            resource_type="workload",
            provider="local",
            ownership=Ownership.AEGIS,
            metadata={"node_id": request.node_id},
        )
        spec: dict[str, Any] = {
            "generation": request.generation,
            "runtime": "oci",
            "artifact_id": build.artifact_id,
            "config": dict(request.config),
        }
        if request.readiness_probe is not None:
            spec["readiness_probe"] = request.readiness_probe
        desired_revision = self._upsert_desired(
            request.build.scope, ResourceState(resource, spec)
        )
        batch = self.reconciliation.plan(
            request.build.scope,
            controller_id=controller_id,
            controller_epoch=controller_epoch,
        )
        decision = next(
            (item for item in batch.decisions if item.resource_id == request.workload_id),
            None,
        )
        if decision is None:
            return DeploymentResult(
                build, DeploymentStatus.NOOP, desired_revision, None,
                reason="no workload reconciliation decision was produced",
            )
        if decision.action == "NOOP":
            return DeploymentResult(
                build, DeploymentStatus.NOOP, desired_revision, decision,
                reason=decision.reason,
            )
        if not decision.authorized or decision.command is None:
            return DeploymentResult(
                build, DeploymentStatus.POLICY_BLOCKED, desired_revision, decision,
                reason=decision.reason,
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
        )

    def _validate_generation(self, request: DeploymentRequest) -> None:
        snapshot = self.repository.load_snapshot(request.build.scope)
        all_resources = snapshot.desired.resources + snapshot.actual.resources
        for item in all_resources:
            if (
                item.resource.resource_id == request.workload_id
                and not (
                    item.resource.provider == "local"
                    and item.resource.resource_type == "workload"
                )
            ):
                raise DeploymentConflictError(
                    "workload_id collides with another resource identity in this project"
                )
            if (
                item.resource.resource_id == request.workload_id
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
    def _resource_ref(request: DeploymentRequest) -> ResourceRef:
        return ResourceRef(
            resource_id=request.workload_id,
            resource_type="workload",
            provider="local",
            ownership=Ownership.AEGIS,
            metadata={"node_id": request.node_id},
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
