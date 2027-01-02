"""Real rollback executor backed by the existing RolloutCoordinator.

The executor validates the pinned plan and release provenance, verifies that the
target is the recorded predecessor of the workload's active rollout, and then
drives the coordinator's existing traffic switch, desired-state restore, and
candidate cleanup callbacks. It never starts a second rollout engine and never
reports success unless the coordinator reached ROLLED_BACK and the resulting
desired/ingress state was verified.
"""
from __future__ import annotations

from typing import Any, Optional
import re

from control_plane.rollback_plan import (
    RollbackPlan,
    verify_rollback_plan_hash,
)
from control_plane.release_snapshot import verify_snapshot_provenance
from control_plane.rollouts import RolloutCoordinator, RolloutPhase


_ARTIFACT_RE = re.compile(r"sha256:[0-9a-f]{64}")
_TERMINAL_EXCLUDED = {RolloutPhase.ROLLED_BACK, RolloutPhase.FAILED}


class RolloutRollbackExecutor:
    """Execute an approved rollback through the live rollout coordinator."""

    def __init__(
        self,
        coordinator: RolloutCoordinator,
        repository: Any,
        artifact_registry: Any,
        ingress_controller: Any = None,
    ):
        if coordinator is None or not callable(getattr(coordinator, "rollback", None)):
            raise ValueError("coordinator must expose rollback(rollout_id)")
        if repository is None or not callable(
            getattr(repository, "load_snapshot", None)
        ):
            raise ValueError("repository must expose load_snapshot(scope)")
        if artifact_registry is None or not callable(
            getattr(artifact_registry, "get", None)
        ):
            raise ValueError("artifact_registry must expose get(artifact_id)")
        self.coordinator = coordinator
        self.repository = repository
        self.artifact_registry = artifact_registry
        self.ingress_controller = ingress_controller

    def _failed(self, error: str, detail: str) -> dict[str, str]:
        return {"status": "FAILED", "error": error, "detail": detail}

    def _indeterminate(self, error: str, detail: str) -> dict[str, str]:
        return {
            "status": "INDETERMINATE",
            "error": error,
            "detail": detail + " Reconciliation required.",
        }

    def _desired_resources(self, scope: str):
        snapshot = self.repository.load_snapshot(scope)
        return snapshot.desired.resources

    def _has_generation(
        self, resources, instance_id: str, generation: int, node_id: Optional[str]
    ) -> bool:
        for item in resources:
            if item.resource.resource_id != instance_id:
                continue
            spec = item.spec or {}
            if spec.get("generation") != generation:
                continue
            metadata = getattr(item.resource, "metadata", {}) or {}
            if node_id is not None and metadata.get("node_id") not in {None, node_id}:
                continue
            return True
        return False

    def _has_stateful_spec(self, resources) -> bool:
        for item in resources:
            spec = item.spec or {}
            if spec.get("volumes"):
                return True
        return False

    def _verify_ingress(self, plan: RollbackPlan, rollout) -> Optional[str]:
        store = getattr(self.ingress_controller, "store", None)
        if store is None or not callable(getattr(store, "get", None)):
            return "ingress route store is unavailable; traffic state cannot be verified"
        try:
            route = store.get(plan.scope, plan.workload_id)
        except KeyError:
            return "ingress route is missing after rollback"
        if not route.enabled:
            return "ingress route is disabled after rollback"
        if route.target_node_id != rollout.previous_node_id:
            return "ingress still targets a non-previous node"
        if route.target_generation != rollout.previous_generation:
            return "ingress still targets a non-previous generation"
        return None

    def __call__(
        self,
        plan: RollbackPlan,
        approval: dict,
        claim: dict,
    ) -> dict[str, str]:
        try:
            if not verify_rollback_plan_hash(plan):
                return self._failed(
                    "plan hash verification failed",
                    "The persisted plan does not match its pinned hash.",
                )
            if (
                plan.snapshot.scope != plan.scope
                or plan.snapshot.workload_id != plan.workload_id
            ):
                return self._failed(
                    "snapshot scope mismatch",
                    "The pinned snapshot scope/workload differs from the plan.",
                )
            if plan.scope != approval.get("scope") or plan.workload_id != approval.get(
                "workload_id"
            ):
                return self._failed(
                    "approval scope mismatch",
                    "The approval does not match the rollback plan.",
                )
            if (
                approval.get("target_generation") != plan.target_generation
                or approval.get("target_node_id") != plan.target_node_id
            ):
                return self._failed(
                    "approval target mismatch",
                    "The approval does not match the rollback target.",
                )
            if not _ARTIFACT_RE.fullmatch(plan.snapshot.artifact_id):
                return self._failed(
                    "invalid artifact identity",
                    "The pinned snapshot artifact is not a sha256 digest.",
                )
            if not verify_snapshot_provenance(plan.snapshot):
                return self._failed(
                    "snapshot provenance verification failed",
                    "The snapshot configuration hash does not match its configuration.",
                )
            if plan.snapshot.target_generation != plan.target_generation:
                return self._failed(
                    "snapshot target mismatch",
                    "The pinned snapshot generation differs from the rollback target.",
                )

            artifact = None
            try:
                artifact = self.artifact_registry.get(
                    plan.snapshot.artifact_id, verify=True, missing_ok=False
                )
            except Exception as exc:
                return self._failed(
                    "artifact unavailable",
                    f"Pinned artifact {plan.snapshot.artifact_id} is not available: {exc}",
                )
            if artifact is None:
                return self._failed(
                    "artifact unavailable",
                    f"Pinned artifact {plan.snapshot.artifact_id} was not found.",
                )

            try:
                rollouts = self.coordinator.store.list(
                    scope=plan.scope, workload_id=plan.workload_id
                )
            except Exception as exc:
                return self._indeterminate(
                    "rollout history unavailable", str(exc)
                )
            candidates = [
                record
                for record in rollouts
                if record.phase not in _TERMINAL_EXCLUDED
            ]
            succeeded = [record for record in candidates if record.phase == RolloutPhase.SUCCEEDED]
            if len(candidates) == 0:
                return self._failed(
                    "no active rollout",
                    "No active or successful rollout exists for this workload; "
                    "the requested rollback target is not a recorded predecessor.",
                )
            if len(candidates) > 1 and len(succeeded) != 1:
                return self._indeterminate(
                    "ambiguous active rollouts",
                    f"Found {len(candidates)} non-rolled-back rollouts; "
                    "refusing to choose one automatically.",
                )
            rollout = succeeded[0] if len(succeeded) == 1 else candidates[0]
            if (
                rollout.previous_generation != plan.target_generation
                or rollout.previous_node_id != plan.target_node_id
            ):
                return self._failed(
                    "target is not the recorded predecessor",
                    f"Active rollout targets generation {rollout.target_generation} "
                    f"on {rollout.target_node_id}; its predecessor is generation "
                    f"{rollout.previous_generation} on {rollout.previous_node_id}.",
                )
            if rollout.stateful:
                return self._failed(
                    "stateful rollback unsupported",
                    "Stateful rollouts remain disabled; rollback would require "
                    "volume handoff and single-writer fencing.",
                )

            try:
                resources = self._desired_resources(plan.scope)
            except Exception as exc:
                return self._indeterminate(
                    "desired state unavailable", str(exc)
                )
            previous_instance = rollout.previous_instance_id or plan.workload_id
            if not self._has_generation(
                resources,
                previous_instance,
                plan.target_generation,
                rollout.previous_node_id,
            ):
                return self._failed(
                    "previous generation missing from desired state",
                    "The pinned predecessor is not present in durable desired state; "
                    "refusing to roll back.",
                )
            if self._has_generation(
                resources,
                rollout.target_instance_id,
                rollout.target_generation,
                rollout.target_node_id,
            ):
                return self._failed(
                    "target generation still desired",
                    "The rollback target generation is still present in desired state; "
                    "rollback state is inconsistent.",
                )
            if self._has_stateful_spec(resources):
                return self._failed(
                    "stateful workload",
                    "Desired state includes volumes; stateful rollback is unsupported.",
                )

            try:
                updated = self.coordinator.rollback(rollout.rollout_id)
            except Exception as exc:
                return self._indeterminate(
                    "rollback coordinator failed", str(exc)
                )
            if updated.phase != RolloutPhase.ROLLED_BACK:
                return self._indeterminate(
                    "rollback did not complete",
                    f"Coordinator phase is {updated.phase.value}; "
                    f"last_error={updated.last_error or 'none'}",
                )

            try:
                resources_after = self._desired_resources(plan.scope)
            except Exception as exc:
                return self._indeterminate(
                    "desired state unreadable after rollback", str(exc)
                )
            if not self._has_generation(
                resources_after,
                previous_instance,
                plan.target_generation,
                rollout.previous_node_id,
            ):
                return self._indeterminate(
                    "previous generation missing after rollback",
                    "Desired state does not contain the predecessor after rollback.",
                )
            if self._has_generation(
                resources_after,
                rollout.target_instance_id,
                rollout.target_generation,
                rollout.target_node_id,
            ):
                return self._indeterminate(
                    "candidate still desired after rollback",
                    "The rolled-back candidate remains in desired state.",
                )
            ingress_error = self._verify_ingress(plan, updated)
            if ingress_error is not None:
                return self._indeterminate("ingress verification failed", ingress_error)
            return {
                "status": "SUCCESS",
                "error": None,
                "detail": (
                    f"Rolled back {plan.workload_id} to generation "
                    f"{plan.target_generation} on {plan.target_node_id} "
                    f"via rollout {updated.rollout_id}."
                ),
            }
        except Exception as exc:
            return self._indeterminate(
                "rollback executor failed", f"{type(exc).__name__}: {exc}"
            )