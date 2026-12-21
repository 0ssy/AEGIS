"""Policy-governed planning and local enqueue for persisted infrastructure drift."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Mapping, Optional
import uuid

from .agent_commands import AgentCommand, AgentCommandInbox, AgentOperation
from .artifacts import ArtifactManifest
from .outbox import OutboxDeliveryResult, OutboxDispatcher
from .contracts import Ownership, ResourceRef
from .state import ResourceState
from .state_store import SQLiteStateRepository, StateRevision
from .reconciler import reconcile


@dataclass(frozen=True)
class ReconciliationDecision:
    scope: str
    resource_id: str
    drift_kind: str
    action: str
    authorized: bool
    reason: str
    command: Optional[AgentCommand] = None


@dataclass(frozen=True)
class ReconciliationBatch:
    scope: str
    desired_revision: int
    actual_revision: int
    controller_id: str
    controller_epoch: int
    decisions: tuple[ReconciliationDecision, ...]


class ReconciliationController:
    """Turn persisted drift into bounded, policy-authorized node commands.

    Planning is non-mutating. No command is created for external resources,
    unsupported changes, missing placement data, or policy denials. Enqueue
    atomically stages commands against the source revisions in the shared
    SQLite outbox, then dispatches them at-least-once to node-local inboxes.
    """

    def __init__(
        self,
        repository: SQLiteStateRepository,
        *,
        authorize: Optional[Callable[[ResourceRef, AgentOperation, str], bool]] = None,
        command_ttl_seconds: int = 120,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        if (
            not isinstance(command_ttl_seconds, int) or isinstance(command_ttl_seconds, bool)
            or command_ttl_seconds < 1
        ):
            raise ValueError("command_ttl_seconds must be a positive integer")
        self.repository = repository
        self.authorize = authorize or (lambda resource, operation, drift_kind: False)
        self.command_ttl_seconds = command_ttl_seconds
        self.clock = clock

    def plan(self, scope: str, *, controller_id: str, controller_epoch: int) -> ReconciliationBatch:
        if (
            not isinstance(controller_id, str) or not controller_id.strip()
            or not isinstance(controller_epoch, int) or isinstance(controller_epoch, bool)
            or controller_epoch < 1
        ):
            raise ValueError("a valid controller identity and epoch are required")
        snapshot = self.repository.load_snapshot(scope)
        drifts = reconcile(snapshot.desired, snapshot.actual)
        decisions = tuple(
            self._decision(
                scope, drift, snapshot.revision, controller_id, controller_epoch,
                snapshot.desired.resources, snapshot.actual.resources
            )
            for drift in drifts
        )
        return ReconciliationBatch(
            scope=scope,
            desired_revision=snapshot.revision.desired_revision,
            actual_revision=snapshot.revision.actual_revision,
            controller_id=controller_id,
            controller_epoch=controller_epoch,
            decisions=decisions,
        )

    def enqueue(
        self,
        batch: ReconciliationBatch,
        *,
        inbox_for_node: Callable[[str], AgentCommandInbox],
        current_controller_id: str,
        current_controller_epoch: int,
        worker_id: Optional[str] = None,
        current_controller: Optional[Callable[[], tuple[str, int]]] = None,
    ) -> tuple[OutboxDeliveryResult, ...]:
        """Atomically stage authorized commands, then deliver them at-least-once."""
        if (
            current_controller_id != batch.controller_id
            or current_controller_epoch != batch.controller_epoch
        ):
            raise PermissionError("controller fence changed after reconciliation planning")
        commands = tuple(
            decision.command
            for decision in batch.decisions
            if decision.authorized and decision.command is not None
        )
        if not commands:
            return ()
        command_ids = self.repository.enqueue_commands(
            batch.scope,
            expected_desired_revision=batch.desired_revision,
            expected_actual_revision=batch.actual_revision,
            commands=commands,
            now=self.clock(),
        )
        dispatcher = OutboxDispatcher(
            self.repository,
            current_controller=current_controller or (
                lambda: (current_controller_id, current_controller_epoch)
            ),
            clock=self.clock,
        )
        return dispatcher.dispatch_once(
            worker_id or f"reconciler-{current_controller_id}-{current_controller_epoch}-{uuid.uuid4()}",
            inbox_for_node=inbox_for_node,
            limit=len(command_ids),
            command_ids=command_ids,
        )

    def _decision(
        self,
        scope: str,
        drift,
        revision: StateRevision,
        controller_id: str,
        controller_epoch: int,
        desired_resources: tuple[ResourceState, ...],
        actual_resources: tuple[ResourceState, ...],
    ) -> ReconciliationDecision:
        desired_resource = self._find_resource(drift.resource, desired_resources)
        actual_resource = self._find_resource(drift.resource, actual_resources)
        resource_state = desired_resource or actual_resource
        resource = resource_state.resource
        if drift.kind == "IN_SYNC":
            return self._plain(scope, drift, "NOOP", False, "resource is already in sync")
        if resource.ownership == Ownership.EXTERNAL:
            return self._plain(scope, drift, "OBSERVE_ONLY", False, "external resources are observation-only")

        operation: Optional[AgentOperation] = None
        generation = None
        payload: Mapping[str, object] = {}
        if drift.kind == "MISSING":
            operation = AgentOperation.START_WORKLOAD
            generation, payload, reason = self._start_payload(drift.desired, resource, scope)
        elif drift.kind == "CHANGED":
            desired_generation = drift.desired.get("generation")
            actual_generation = drift.actual.get("generation")
            if (
                not isinstance(desired_generation, int) or isinstance(desired_generation, bool)
                or not isinstance(actual_generation, int) or isinstance(actual_generation, bool)
            ):
                return self._plain(scope, drift, "BLOCKED", False, "changed workloads require integer desired and actual generations")
            if desired_generation <= actual_generation:
                return self._plain(scope, drift, "BLOCKED", False, "changed spec requires a strictly newer workload generation")
            operation = AgentOperation.START_WORKLOAD
            generation, payload, reason = self._start_payload(drift.desired, resource, scope)
        elif drift.kind == "NOT_READY":
            return self._plain(
                scope, drift, "WAIT_READINESS", False,
                "workload is running but its required OCI healthcheck is not healthy",
            )
        elif drift.kind == "UNHEALTHY":
            desired_generation = drift.desired.get("generation")
            generation = drift.actual.get("generation")
            if (
                not isinstance(generation, int) or isinstance(generation, bool)
                or not isinstance(desired_generation, int) or isinstance(desired_generation, bool)
                or generation != desired_generation
            ):
                return self._plain(scope, drift, "BLOCKED", False, "unhealthy workload generation does not match desired generation")
            operation = AgentOperation.RESTART_WORKLOAD
            reason = "unhealthy managed workload can be restarted after policy approval"
        elif drift.kind == "UNEXPECTED":
            operation = AgentOperation.STOP_WORKLOAD
            generation = drift.actual.get("generation")
            reason = "unexpected AEGIS-managed workload can be stopped after policy approval"
            if not isinstance(generation, int) or isinstance(generation, bool) or generation < 1:
                return self._plain(scope, drift, "BLOCKED", False, "unexpected workload has no valid generation")
        else:
            return self._plain(scope, drift, "OBSERVE_ONLY", False, "unsupported drift category")

        if generation is None:
            return self._plain(scope, drift, "BLOCKED", False, reason)

        if not self._authorized(resource, operation, drift.kind):
            return self._plain(scope, drift, "BLOCKED_POLICY", False, "policy did not authorize this operation")

        node_id = resource.metadata.get("node_id")
        if not isinstance(node_id, str) or not node_id.strip():
            return self._plain(scope, drift, "NEEDS_PLACEMENT", False, "resource metadata has no target node_id")

        now = self.clock()
        if now.tzinfo is None:
            raise ValueError("reconciliation clock must be timezone-aware")
        failure_marker = ""
        failure_time = ""
        for acknowledgement in self.repository.agent_acknowledgements(scope):
            if (
                acknowledgement["node_id"] == node_id
                and acknowledgement["workload_id"] == resource.resource_id
                and acknowledgement["workload_generation"] == generation
                and acknowledgement["status"] in {"FAILED", "REJECTED"}
            ):
                if acknowledgement["received_at"] >= failure_time:
                    failure_time = acknowledgement["received_at"]
                    failure_marker = acknowledgement["fingerprint"]
        identity = f"{scope}|{resource.provider}|{resource.resource_type}|{resource.resource_id}|{operation.value}|{generation}|{revision.desired_revision}|{revision.actual_revision}|{controller_id}|{controller_epoch}|{failure_marker}"
        command_id = str(uuid.uuid5(uuid.NAMESPACE_URL, "aegis-command:" + identity))
        correlation_id = str(uuid.uuid5(uuid.NAMESPACE_URL, "aegis-correlation:" + command_id))
        command_payload = dict(payload)
        command_payload["scope"] = scope
        command = AgentCommand(
            target_node_id=node_id,
            workload_id=resource.resource_id,
            workload_generation=generation,
            operation=operation,
            controller_id=controller_id,
            controller_epoch=controller_epoch,
            idempotency_key="reconcile:" + command_id,
            correlation_id=correlation_id,
            issued_at=now.astimezone(timezone.utc).isoformat(),
            deadline=(now + timedelta(seconds=self.command_ttl_seconds)).astimezone(timezone.utc).isoformat(),
            payload=command_payload,
            command_id=command_id,
        )
        return ReconciliationDecision(
            scope=scope, resource_id=resource.resource_id, drift_kind=drift.kind,
            action=operation.value, authorized=True, reason=reason, command=command,
        )

    def _authorized(self, resource: ResourceRef, operation: AgentOperation, drift_kind: str) -> bool:
        try:
            return self.authorize(resource, operation, drift_kind) is True
        except Exception:
            return False

    @staticmethod
    def _start_payload(spec: Mapping[str, object], resource: ResourceRef, scope: str):
        generation = spec.get("generation")
        artifact_id = spec.get("artifact_id")
        runtime = spec.get("runtime")
        config = spec.get("config", {})
        if not isinstance(generation, int) or isinstance(generation, bool) or generation < 1:
            return None, {}, "desired workload has no valid generation"
        if not isinstance(artifact_id, str) or not isinstance(runtime, str):
            return None, {}, "desired workload is missing immutable artifact or runtime"
        if runtime != "oci" or not isinstance(config, Mapping):
            return None, {}, "desired workload runtime or config is unsupported"
        readiness_probe = spec.get("readiness_probe")
        if readiness_probe is not None and readiness_probe != "oci_healthcheck":
            return None, {}, "desired workload readiness_probe is unsupported"
        payload = {
            "artifact_id": artifact_id, "runtime": runtime,
            "config": dict(config), "scope": scope,
        }
        if readiness_probe is not None:
            payload["readiness_probe"] = readiness_probe
        artifact_manifest = spec.get("artifact_manifest")
        if artifact_manifest is not None:
            try:
                manifest = ArtifactManifest.from_dict(artifact_manifest)
            except (TypeError, ValueError):
                return None, {}, "desired workload artifact manifest is invalid"
            if manifest.artifact_id != artifact_id:
                return None, {}, "desired workload artifact manifest does not match its image"
            payload["artifact_manifest"] = manifest.to_dict()
        return generation, payload, "desired workload can be started"

    @staticmethod
    def _find_resource(target: ResourceRef, resources: tuple[ResourceState, ...]) -> Optional[ResourceState]:
        for item in resources:
            if (
                item.resource.provider == target.provider
                and item.resource.resource_type == target.resource_type
                and item.resource.resource_id == target.resource_id
            ):
                return item
        return None

    @staticmethod
    def _plain(scope, drift, action, authorized, reason):
        return ReconciliationDecision(
            scope=scope, resource_id=drift.resource.resource_id,
            drift_kind=drift.kind, action=action, authorized=authorized, reason=reason,
        )
