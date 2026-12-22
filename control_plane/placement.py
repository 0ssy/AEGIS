"""Deterministic multi-node placement and bounded orchestration primitives.

This module keeps scheduling decisions in the control plane while making the
node-local state boundary explicit. It does not open transports or execute
commands remotely; callers provide a dispatch function for their deployment.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import wraps
import math
import threading
from typing import Callable, Mapping, Optional

from .nodes import NodeHealth, NodeRecord, NodeRegistry, NodeTrustState


def _serialized(method):
    @wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return wrapper


@dataclass(frozen=True)
class WorkloadSpec:
    """A schedulable workload with explicit resource and capability needs."""

    workload_id: str
    cpu_cores: int = 0
    memory_mb: int = 0
    ephemeral_storage_mb: int = 0
    runtimes: tuple[str, ...] = ()
    labels: Mapping[str, str] = field(default_factory=dict)
    contract_version: str = "1.0"

    def __post_init__(self) -> None:
        if not isinstance(self.workload_id, str) or not self.workload_id.strip():
            raise ValueError("workload_id must not be empty")
        if self.contract_version != "1.0":
            raise ValueError("unsupported workload resource contract version")
        for name, value in (("cpu_cores", self.cpu_cores), ("memory_mb", self.memory_mb), ("ephemeral_storage_mb", self.ephemeral_storage_mb)):
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if not isinstance(self.runtimes, tuple) or any(
            not isinstance(item, str) or not item.strip() for item in self.runtimes
        ):
            raise ValueError("runtimes must be a tuple of non-empty strings")
        if not isinstance(self.labels, Mapping) or any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in self.labels.items()
        ):
            raise ValueError("labels must map strings to strings")


@dataclass(frozen=True)
class PlacementDecision:
    workload_id: str
    node_id: str
    attempt: int
    reason: str
    decided_at: str


@dataclass(frozen=True)
class DispatchResult:
    workload_id: str
    node_id: str
    accepted: bool
    attempts: int
    duplicate: bool = False
    error: Optional[str] = None


@dataclass(frozen=True)
class ReconcileAction:
    node_id: str
    action: str
    workload_id: str


@dataclass
class NodeLocalState:
    """State owned by one node and never implicitly combined with another."""

    desired_workloads: set[str] = field(default_factory=set)
    actual_workloads: set[str] = field(default_factory=set)
    last_reconciled_generation: int = 0


class NodeLocalStateBoundary:
    """Maintain per-node desired/actual state with explicit node scoping."""

    def __init__(self) -> None:
        self._state: dict[str, NodeLocalState] = {}

    def _for(self, node_id: str) -> NodeLocalState:
        if not node_id.strip():
            raise ValueError("node_id must not be empty")
        return self._state.setdefault(node_id, NodeLocalState())

    def set_desired(self, node_id: str, workload_ids: set[str], *, generation: int = 0) -> None:
        state = self._for(node_id)
        state.desired_workloads = set(workload_ids)
        state.last_reconciled_generation = generation

    def report_actual(self, node_id: str, workload_ids: set[str]) -> None:
        self._for(node_id).actual_workloads = set(workload_ids)

    def snapshot(self, node_id: str) -> NodeLocalState:
        state = self._for(node_id)
        return NodeLocalState(
            desired_workloads=set(state.desired_workloads),
            actual_workloads=set(state.actual_workloads),
            last_reconciled_generation=state.last_reconciled_generation,
        )

    def reconcile(self, node_id: str) -> tuple[ReconcileAction, ...]:
        state = self._for(node_id)
        starts = sorted(state.desired_workloads - state.actual_workloads)
        stops = sorted(state.actual_workloads - state.desired_workloads)
        return tuple(
            [ReconcileAction(node_id, "START", workload_id) for workload_id in starts]
            + [ReconcileAction(node_id, "STOP", workload_id) for workload_id in stops]
        )


class DeterministicScheduler:
    """Choose the first eligible node in stable node-id order."""

    def __init__(
        self,
        registry: NodeRegistry,
        *,
        resource_usage_max_age_seconds: float = 60.0,
        max_cpu_load_per_core: float = 2.0,
        memory_reserve_mb: int = 256,
        minimum_disk_available_gb: float = 1.0,
        max_container_memory_fraction: float = 0.95,
        max_container_cpu_percent: float = 200.0,
        max_container_pids: int = 115,
    ) -> None:
        if (
            isinstance(resource_usage_max_age_seconds, bool)
            or not isinstance(resource_usage_max_age_seconds, (int, float))
            or not math.isfinite(resource_usage_max_age_seconds)
            or resource_usage_max_age_seconds <= 0
        ):
            raise ValueError("resource_usage_max_age_seconds must be finite and positive")
        if (
            isinstance(max_cpu_load_per_core, bool)
            or not isinstance(max_cpu_load_per_core, (int, float))
            or not math.isfinite(max_cpu_load_per_core)
            or max_cpu_load_per_core <= 0
        ):
            raise ValueError("max_cpu_load_per_core must be finite and positive")
        if not isinstance(memory_reserve_mb, int) or isinstance(memory_reserve_mb, bool) or memory_reserve_mb < 0:
            raise ValueError("memory_reserve_mb must be a non-negative integer")
        if (
            isinstance(minimum_disk_available_gb, bool)
            or not isinstance(minimum_disk_available_gb, (int, float))
            or not math.isfinite(minimum_disk_available_gb)
            or minimum_disk_available_gb < 0
        ):
            raise ValueError("minimum_disk_available_gb must be finite and non-negative")
        self.registry = registry
        self.resource_usage_max_age_seconds = float(resource_usage_max_age_seconds)
        self.max_cpu_load_per_core = float(max_cpu_load_per_core)
        self.memory_reserve_mb = memory_reserve_mb
        self.minimum_disk_available_gb = float(minimum_disk_available_gb)
        if (
            isinstance(max_container_memory_fraction, bool)
            or not isinstance(max_container_memory_fraction, (int, float))
            or not math.isfinite(max_container_memory_fraction)
            or not 0 < max_container_memory_fraction <= 1
        ):
            raise ValueError("max_container_memory_fraction must be in (0, 1]")
        if (
            isinstance(max_container_cpu_percent, bool)
            or not isinstance(max_container_cpu_percent, (int, float))
            or not math.isfinite(max_container_cpu_percent)
            or max_container_cpu_percent <= 0
        ):
            raise ValueError("max_container_cpu_percent must be finite and positive")
        if (
            not isinstance(max_container_pids, int)
            or isinstance(max_container_pids, bool)
            or max_container_pids < 1
        ):
            raise ValueError("max_container_pids must be a positive integer")
        self.max_container_memory_fraction = float(max_container_memory_fraction)
        self.max_container_cpu_percent = float(max_container_cpu_percent)
        self.max_container_pids = max_container_pids
        self._lock = threading.RLock()
        self._assignments: dict[str, str] = {}
        self._reserved_cpu: dict[str, int] = {}
        self._reserved_memory: dict[str, int] = {}
        self._reserved_disk_mb: dict[str, int] = {}
        self._reservations: dict[str, tuple[str, int, int, int]] = {}


    @_serialized
    def reserve(self, workload: WorkloadSpec, node_id: str) -> PlacementDecision:
        """Restore or explicitly reserve a workload on an eligible node."""
        node = self.registry.get(node_id)
        existing = self._reservations.get(workload.workload_id)
        if existing is not None and existing[0] != node_id:
            self.release(workload.workload_id)
            existing = None
        if not self._eligible(
            node, workload, ignore_workload_id=workload.workload_id
        ):
            raise RuntimeError(
                f"node {node_id!r} does not satisfy workload capacity or capabilities"
            )
        previous = self._reservations.get(workload.workload_id)
        reserved_cpu = max(previous[1], workload.cpu_cores) if previous else workload.cpu_cores
        reserved_memory = max(previous[2], workload.memory_mb) if previous else workload.memory_mb
        reserved_disk = max(previous[3], workload.ephemeral_storage_mb) if previous else workload.ephemeral_storage_mb
        if previous is not None:
            self._reserved_cpu[node_id] = max(
                0, self._reserved_cpu.get(node_id, 0) - previous[1]
            )
            self._reserved_memory[node_id] = max(
                0, self._reserved_memory.get(node_id, 0) - previous[2]
            )
            self._reserved_disk_mb[node_id] = max(
                0, self._reserved_disk_mb.get(node_id, 0) - previous[3]
            )
        self._assignments[workload.workload_id] = node_id
        self._reserved_cpu[node_id] = self._reserved_cpu.get(node_id, 0) + reserved_cpu
        self._reserved_memory[node_id] = self._reserved_memory.get(node_id, 0) + reserved_memory
        self._reserved_disk_mb[node_id] = self._reserved_disk_mb.get(node_id, 0) + reserved_disk
        self._reservations[workload.workload_id] = (
            node_id, reserved_cpu, reserved_memory, reserved_disk
        )
        return self._decision(workload, node_id, 1, "restored-or-pending-reservation")

    @_serialized
    def commit_reservation(self, workload: WorkloadSpec, node_id: str) -> PlacementDecision:
        """Commit exact resources after the desired-state update succeeds."""
        node = self.registry.get(node_id)
        previous = self._reservations.get(workload.workload_id)
        if previous is not None and previous[0] != node_id:
            self.release(workload.workload_id)
            previous = None
        if not self._eligible(node, workload, ignore_workload_id=workload.workload_id):
            raise RuntimeError("committed workload no longer fits its selected node")
        if previous is not None:
            self._reserved_cpu[node_id] = max(
                0, self._reserved_cpu.get(node_id, 0) - previous[1]
            )
            self._reserved_memory[node_id] = max(
                0, self._reserved_memory.get(node_id, 0) - previous[2]
            )
            self._reserved_disk_mb[node_id] = max(
                0, self._reserved_disk_mb.get(node_id, 0) - previous[3]
            )
        self._assignments[workload.workload_id] = node_id
        self._reserved_cpu[node_id] = self._reserved_cpu.get(node_id, 0) + workload.cpu_cores
        self._reserved_memory[node_id] = self._reserved_memory.get(node_id, 0) + workload.memory_mb
        self._reserved_disk_mb[node_id] = self._reserved_disk_mb.get(node_id, 0) + workload.ephemeral_storage_mb
        self._reservations[workload.workload_id] = (
            node_id, workload.cpu_cores, workload.memory_mb, workload.ephemeral_storage_mb
        )
        return self._decision(workload, node_id, 1, "committed-reservation")

    @_serialized
    def placement(self, workload: WorkloadSpec, *, attempt: int = 1) -> PlacementDecision:
        existing = self._assignments.get(workload.workload_id)
        if existing and self._eligible(
            self.registry.get(existing),
            workload,
            ignore_workload_id=workload.workload_id,
        ):
            previous = self._reservations.get(workload.workload_id, (existing, 0, 0, 0))
            self._reserved_cpu[existing] = (
                self._reserved_cpu.get(existing, 0) - previous[1] + workload.cpu_cores
            )
            self._reserved_memory[existing] = (
                self._reserved_memory.get(existing, 0) - previous[2] + workload.memory_mb
            )
            self._reserved_disk_mb[existing] = (
                self._reserved_disk_mb.get(existing, 0) - previous[3] + workload.ephemeral_storage_mb
            )
            self._reservations[workload.workload_id] = (
                existing, workload.cpu_cores, workload.memory_mb, workload.ephemeral_storage_mb
            )
            return self._decision(workload, existing, attempt, "existing-assignment")
        if existing:
            self.release(workload.workload_id)

        for node in self.registry.list():
            if not self._eligible(node, workload):
                continue
            self._assignments[workload.workload_id] = node.node_id
            self._reserved_cpu[node.node_id] = self._reserved_cpu.get(node.node_id, 0) + workload.cpu_cores
            self._reserved_memory[node.node_id] = self._reserved_memory.get(node.node_id, 0) + workload.memory_mb
            self._reserved_disk_mb[node.node_id] = self._reserved_disk_mb.get(node.node_id, 0) + workload.ephemeral_storage_mb
            self._reservations[workload.workload_id] = (node.node_id, workload.cpu_cores, workload.memory_mb, workload.ephemeral_storage_mb)
            return self._decision(workload, node.node_id, attempt, "deterministic-first-fit")
        raise RuntimeError(f"no eligible node for workload {workload.workload_id!r}")

    @_serialized
    def release(
        self, workload_id: str, *, cpu_cores: int = 0, memory_mb: int = 0,
        ephemeral_storage_mb: int = 0,
    ) -> None:
        reservation = self._reservations.pop(workload_id, None)
        node_id = self._assignments.pop(workload_id, None)
        if reservation is not None:
            node_id, reserved_cpu, reserved_memory, reserved_disk = reservation
        else:
            reserved_cpu, reserved_memory, reserved_disk = cpu_cores, memory_mb, ephemeral_storage_mb
        if node_id is None:
            return
        self._reserved_cpu[node_id] = max(0, self._reserved_cpu.get(node_id, 0) - reserved_cpu)
        self._reserved_memory[node_id] = max(0, self._reserved_memory.get(node_id, 0) - reserved_memory)
        self._reserved_disk_mb[node_id] = max(0, self._reserved_disk_mb.get(node_id, 0) - reserved_disk)

    @_serialized
    def assigned_node(self, workload_id: str) -> Optional[str]:
        return self._assignments.get(workload_id)

    def _eligible(
        self,
        node: NodeRecord,
        workload: WorkloadSpec,
        *,
        ignore_workload_id: Optional[str] = None,
    ) -> bool:
        caps = node.capabilities
        reserved_cpu = self._reserved_cpu.get(node.node_id, 0)
        reserved_memory = self._reserved_memory.get(node.node_id, 0)
        reserved_disk = self._reserved_disk_mb.get(node.node_id, 0)
        own = self._reservations.get(ignore_workload_id) if ignore_workload_id else None
        if own is not None and own[0] == node.node_id:
            reserved_cpu -= own[1]
            reserved_memory -= own[2]
            reserved_disk -= own[3]
        if not (
            node.trust_state == NodeTrustState.TRUSTED
            and node.health == NodeHealth.ONLINE
            and caps.cpu_cores - reserved_cpu >= workload.cpu_cores
            and caps.memory_mb - reserved_memory >= workload.memory_mb
            and caps.disk_gb * 1024 - reserved_disk >= workload.ephemeral_storage_mb
            and set(workload.runtimes).issubset(caps.runtimes)
            and all(caps.labels.get(key) == value for key, value in workload.labels.items())
        ):
            return False

        # Do not double-count an existing workload's observed use when
        # validating its own reservation update. New placements must satisfy
        # both declared reservations and the latest live host observations.
        if own is None:
            usage = node.metadata.get("resource_usage")
            if usage is not None:
                if not isinstance(usage, Mapping):
                    return False
                try:
                    observed_at = datetime.fromisoformat(usage["observed_at"])
                    if observed_at.tzinfo is None:
                        return False
                    age = (
                        datetime.now(timezone.utc)
                        - observed_at.astimezone(timezone.utc)
                    ).total_seconds()
                    if age < -30 or age > self.resource_usage_max_age_seconds:
                        return False
                except (KeyError, TypeError, ValueError):
                    return False
                cpu_count = usage.get("cpu_count")
                cpu_load = usage.get("cpu_load_1m")
                if (
                    isinstance(cpu_count, int) and not isinstance(cpu_count, bool)
                    and cpu_count > 0 and isinstance(cpu_load, (int, float))
                    and not isinstance(cpu_load, bool)
                    and cpu_load / cpu_count >= self.max_cpu_load_per_core
                ):
                    return False
                memory_available = usage.get("memory_available_mb")
                if (
                    isinstance(memory_available, int)
                    and not isinstance(memory_available, bool)
                    and memory_available < workload.memory_mb + self.memory_reserve_mb
                ):
                    return False
                disk_available = usage.get("disk_available_gb")
                if (
                    isinstance(disk_available, (int, float))
                    and not isinstance(disk_available, bool)
                    and disk_available < self.minimum_disk_available_gb + workload.ephemeral_storage_mb / 1024
                ):
                    return False
                if "workloads" in usage:
                    container_samples = usage["workloads"]
                    if (
                        not isinstance(container_samples, list)
                        or len(container_samples) > 1024
                    ):
                        return False
                    container_cpu_cores = 0.0
                    container_memory_mb = 0.0
                    for sample in container_samples:
                        if not isinstance(sample, Mapping):
                            return False
                        sample_node = sample.get("node_id")
                        sample_cpu = sample.get("cpu_percent")
                        sample_used = sample.get("memory_used_bytes")
                        sample_limit = sample.get("memory_limit_bytes")
                        sample_pids = sample.get("pids")
                        if (
                            sample_node != node.node_id
                            or not isinstance(sample.get("workload_id"), str)
                            or not sample["workload_id"]
                            or isinstance(sample_cpu, bool)
                            or not isinstance(sample_cpu, (int, float))
                            or not math.isfinite(sample_cpu)
                            or sample_cpu < 0
                            or not isinstance(sample_used, int)
                            or isinstance(sample_used, bool)
                            or sample_used < 0
                            or not isinstance(sample_limit, int)
                            or isinstance(sample_limit, bool)
                            or sample_limit < 1
                            or not isinstance(sample_pids, int)
                            or isinstance(sample_pids, bool)
                            or sample_pids < 0
                        ):
                            return False
                        memory_fraction = sample_used / sample_limit
                        if (
                            memory_fraction >= self.max_container_memory_fraction
                            or sample_cpu >= self.max_container_cpu_percent
                            or sample_pids >= self.max_container_pids
                        ):
                            return False
                        container_cpu_cores += sample_cpu / 100.0
                        container_memory_mb += sample_used / (1024.0 ** 2)
                    if (
                        container_cpu_cores + workload.cpu_cores
                        > caps.cpu_cores * self.max_cpu_load_per_core
                    ):
                        return False
                    if (
                        container_memory_mb + workload.memory_mb
                        + self.memory_reserve_mb > caps.memory_mb
                    ):
                        return False
        return True

    @staticmethod
    def _decision(workload: WorkloadSpec, node_id: str, attempt: int, reason: str) -> PlacementDecision:
        return PlacementDecision(
            workload_id=workload.workload_id,
            node_id=node_id,
            attempt=attempt,
            reason=reason,
            decided_at=datetime.now(timezone.utc).isoformat(),
        )


class MultiNodeOrchestrator:
    """Dispatch workloads with idempotency, retry, failure, and reconnect handling."""

    def __init__(
        self,
        registry: NodeRegistry,
        *,
        scheduler: Optional[DeterministicScheduler] = None,
        local_state: Optional[NodeLocalStateBoundary] = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self.registry = registry
        self.scheduler = scheduler or DeterministicScheduler(registry)
        self.local_state = local_state or NodeLocalStateBoundary()
        self.clock = clock
        self._completed: set[str] = set()

    def dispatch(
        self,
        workload: WorkloadSpec,
        sender: Callable[[str, WorkloadSpec], bool],
        *,
        max_attempts: int = 3,
    ) -> DispatchResult:
        if max_attempts < 1:
            raise ValueError("max_attempts must be positive")
        if workload.workload_id in self._completed:
            node_id = self.scheduler.assigned_node(workload.workload_id) or "unknown"
            return DispatchResult(workload.workload_id, node_id, True, 0, duplicate=True)

        last_error: Optional[str] = None
        attempts = 0
        for attempt in range(1, max_attempts + 1):
            attempts = attempt
            try:
                decision = self.scheduler.placement(workload, attempt=attempt)
            except RuntimeError as exc:
                last_error = str(exc)
                break
            if sender(decision.node_id, workload):
                self._completed.add(workload.workload_id)
                current = self.local_state.snapshot(decision.node_id)
                desired = set(current.desired_workloads)
                desired.add(workload.workload_id)
                self.local_state.set_desired(
                    decision.node_id,
                    desired,
                    generation=self.registry.get(decision.node_id).generation,
                )
                return DispatchResult(workload.workload_id, decision.node_id, True, attempt)
            last_error = f"dispatch rejected by {decision.node_id}"
            self.registry.mark_offline(decision.node_id)
            self.scheduler.release(workload.workload_id)
        return DispatchResult(workload.workload_id, self.scheduler.assigned_node(workload.workload_id) or "", False, attempts, error=last_error)

    def detect_failures(self, *, timeout_seconds: float) -> tuple[str, ...]:
        if timeout_seconds < 0:
            raise ValueError("timeout_seconds must not be negative")
        now = self.clock()
        failed: list[str] = []
        for node in self.registry.list():
            if node.health != NodeHealth.ONLINE or not node.last_heartbeat:
                continue
            heartbeat = datetime.fromisoformat(node.last_heartbeat)
            if (now - heartbeat).total_seconds() > timeout_seconds:
                self.registry.mark_offline(node.node_id)
                failed.append(node.node_id)
        return tuple(failed)

    def reconnect(self, node_id: str, actual_workloads: set[str]) -> tuple[ReconcileAction, ...]:
        node = self.registry.get(node_id)
        if node.health != NodeHealth.ONLINE:
            raise PermissionError("node must be online before reconnect reconciliation")
        self.local_state.report_actual(node_id, actual_workloads)
        return self.local_state.reconcile(node_id)
