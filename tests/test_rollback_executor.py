"""Tests for the real coordinator-backed rollback executor."""
from __future__ import annotations

import os
import tempfile
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace

from control_plane.authorization import AuthorizationStore
from control_plane.rollback_executor import RolloutRollbackExecutor
from control_plane.rollback_plan import (
    configure_rollback_store,
    create_rollback_plan,
    decide_rollback_plan,
    execute_rollback_plan,
    get_plan_details,
    reconcile_rollback_execution,
)
from control_plane.release_snapshot import create_release_snapshot
from control_plane.rollouts import RolloutPhase
from control_plane.state import DesiredState, ResourceState


def resource(resource_id, generation, node_id, volumes=None):
    metadata = {"node_id": node_id}
    if volumes:
        metadata["volumes"] = volumes
    return ResourceState(
        SimpleNamespace(
            resource_id=resource_id,
            resource_type="deployment",
            metadata=metadata,
        ),
        {"generation": generation, **(volumes or {})},
    )


class FakeStore:
    def __init__(self, rollouts):
        self.rollouts = tuple(rollouts)

    def list(self, *, scope=None, workload_id=None):
        return tuple(
            record
            for record in self.rollouts
            if (scope is None or record.scope == scope)
            and (workload_id is None or record.workload_id == workload_id)
        )


class FakeCoordinator:
    def __init__(self, rollouts, fail=False):
        self.store = FakeStore(rollouts)
        self.fail = fail
        self.calls = []

    def rollback(self, rollout_id):
        self.calls.append(rollout_id)
        if self.fail:
            raise RuntimeError("simulated coordinator failure")
        rollout = next(
            record for record in self.store.rollouts
            if record.rollout_id == rollout_id
        )
        rollout.phase = RolloutPhase.ROLLED_BACK
        rollout.last_error = None
        return rollout


class FakeRegistry:
    def __init__(self, artifacts):
        self.artifacts = artifacts

    def get(self, artifact_id, verify=True, missing_ok=False):
        if artifact_id not in self.artifacts:
            if missing_ok:
                return None
            raise KeyError(artifact_id)
        return self.artifacts[artifact_id]


class FakeIngress:
    def __init__(self, node_id, generation):
        self.store = self
        self.node_id = node_id
        self.generation = generation

    def get(self, scope, workload_id):
        return SimpleNamespace(
            enabled=True,
            target_node_id=self.node_id,
            target_generation=self.generation,
        )


class RolloutRollbackExecutorTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        configure_rollback_store(os.path.join(self.tempdir.name, "rollback.sqlite"))
        self.authz = AuthorizationStore(os.path.join(self.tempdir.name, "authz.sqlite"))
        self.authz.bind_role("api", "dev-1", "developer", "project/p1/*")
        self.authz.bind_role("api", "op-1", "operator", "project/p1/*")
        self.artifact_id = "sha256:" + ("a" * 64)
        self.clock = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def _plan(self, target_generation=2, target_node="n2"):
        snapshot = create_release_snapshot(
            scope="p1",
            workload_id="web",
            artifact_id=self.artifact_id,
            config={"replicas": 2},
            target_generation=target_generation,
            created_at=self.clock,
        )
        plan = create_rollback_plan(
            scope="p1",
            workload_id="web",
            snapshot=snapshot,
            target_generation=target_generation,
            target_node_id=target_node,
            reason="test rollback",
            generated_by_principal_id="dev-1",
            generated_at=self.clock,
        )
        approval = decide_rollback_plan(
            plan, "op-1", self.authz, "project/p1/*", "approve"
        )
        return plan, approval

    def _executor(self, rollout, resources, current=None, fail=False, artifact=True):
        if current is None:
            current = (rollout.previous_node_id, rollout.previous_generation)
        self.ingress = FakeIngress(*current)
        self.repository = SimpleNamespace(
            load_snapshot=lambda scope: SimpleNamespace(
                desired=DesiredState(resources=resources)
            )
        )
        registry = FakeRegistry(
            {self.artifact_id: {"artifact_id": self.artifact_id}}
            if artifact else {}
        )
        coordinator = FakeCoordinator([rollout], fail=fail)
        return RolloutRollbackExecutor(
            coordinator, self.repository, registry, self.ingress
        ), coordinator

    def _rollout(self, phase="SUCCEEDED", previous_generation=2, previous_node="n2",
                 target_generation=3, target_node="n3", stateful=False):
        return SimpleNamespace(
            rollout_id="r1",
            scope="p1",
            workload_id="web",
            previous_generation=previous_generation,
            previous_node_id=previous_node,
            previous_instance_id="web-prev",
            target_generation=target_generation,
            target_node_id=target_node,
            target_instance_id="web-next",
            phase=RolloutPhase(phase),
            created_at=self.clock.isoformat(),
            updated_at=self.clock.isoformat(),
            stable_until=None,
            last_error=None,
            cleanup_error=None,
            version=1,
            stateful=stateful,
        )

    def _result(self, plan, approval, rollout, resources, **kwargs):
        executor, coordinator = self._executor(rollout, resources, **kwargs)
        return executor(plan, approval, {"execution_id": "e1"}), coordinator

    def test_success_uses_coordinator_and_verifies_ingress(self):
        plan, approval = self._plan()
        rollout = self._rollout()
        resources = (resource("web-prev", 2, "n2"),)
        result, coordinator = self._result(plan, approval, rollout, resources)
        self.assertEqual(result["status"], "SUCCESS")
        self.assertEqual(coordinator.calls, ["r1"])

    def test_target_must_be_recorded_predecessor(self):
        plan, approval = self._plan(target_generation=1, target_node="n1")
        rollout = self._rollout()
        resources = (resource("web-prev", 2, "n2"),)
        result, coordinator = self._result(plan, approval, rollout, resources)
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(coordinator.calls, [])

    def test_missing_artifact_fails_before_side_effects(self):
        plan, approval = self._plan()
        rollout = self._rollout()
        resources = (resource("web-prev", 2, "n2"),)
        result, coordinator = self._result(
            plan, approval, rollout, resources, artifact=False
        )
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(coordinator.calls, [])

    def test_no_active_rollout_fails(self):
        plan, approval = self._plan()
        rollout = self._rollout()
        rollout.phase = RolloutPhase.ROLLED_BACK
        resources = (resource("web-prev", 2, "n2"),)
        result, coordinator = self._result(plan, approval, rollout, resources)
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(coordinator.calls, [])

    def test_stateful_rollout_fails(self):
        plan, approval = self._plan()
        rollout = self._rollout(stateful=True)
        resources = (resource("web-prev", 2, "n2"),)
        result, coordinator = self._result(plan, approval, rollout, resources)
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(coordinator.calls, [])

    def test_coordinator_failure_is_indeterminate(self):
        plan, approval = self._plan()
        rollout = self._rollout()
        resources = (resource("web-prev", 2, "n2"),)
        result, coordinator = self._result(
            plan, approval, rollout, resources, fail=True
        )
        self.assertEqual(result["status"], "INDETERMINATE")
        self.assertEqual(coordinator.calls, ["r1"])

    def test_ingress_verification_failure_is_indeterminate(self):
        plan, approval = self._plan()
        rollout = self._rollout()
        resources = (resource("web-prev", 2, "n2"),)
        result, _ = self._result(
            plan, approval, rollout, resources, current=("n3", 3)
        )
        self.assertEqual(result["status"], "INDETERMINATE")

    def test_execution_persists_success_and_rejects_duplicate(self):
        plan, approval = self._plan()
        rollout = self._rollout()
        resources = (resource("web-prev", 2, "n2"),)
        executor, _ = self._executor(rollout, resources)
        execution = execute_rollback_plan(
            plan.plan_id,
            principal_id="op-1",
            authorization_store=self.authz,
            resource_scope="project/p1/*",
            executor=executor,
        )
        self.assertEqual(execution["execution_status"], "SUCCESS")
        self.assertFalse(execution["reconcile_required"])
        details = get_plan_details(plan.plan_id)
        self.assertEqual(details["execution_status"], "EXECUTED")
        with self.assertRaises(Exception):
            execute_rollback_plan(
                plan.plan_id,
                principal_id="op-1",
                authorization_store=self.authz,
                resource_scope="project/p1/*",
                executor=executor,
            )

    def test_indeterminate_execution_requires_reconciliation(self):
        plan, approval = self._plan()
        rollout = self._rollout()
        resources = (resource("web-prev", 2, "n2"),)
        executor, _ = self._executor(rollout, resources, fail=True)
        execution = execute_rollback_plan(
            plan.plan_id,
            principal_id="op-1",
            authorization_store=self.authz,
            resource_scope="project/p1/*",
            executor=executor,
        )
        self.assertEqual(execution["execution_status"], "INDETERMINATE")
        self.assertTrue(execution["reconcile_required"])
        reconciled = reconcile_rollback_execution(
            execution["execution_id"],
            principal_id="op-1",
            authorization_store=self.authz,
            resource_scope="project/p1/*",
            outcome="SUCCESS",
            detail="operator verified previous traffic",
        )
        self.assertEqual(reconciled["status"], "SUCCESS")
        self.assertFalse(reconciled["reconcile_required"])
        details = get_plan_details(plan.plan_id)
        self.assertEqual(details["execution_status"], "EXECUTED")


if __name__ == "__main__":
    unittest.main()