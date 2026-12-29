import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch
from datetime import datetime, timezone

from control_plane.authorization import AuthorizationStore, AuthorizationError
from control_plane.release_snapshot import create_release_snapshot
from control_plane.release_health import record_release_health, HealthStatus
from control_plane.rollback_plan import (
    create_rollback_plan,
    approve_rollback_plan,
    execute_rollback_plan,
    RollbackPlanError,
    reset_default_store,
)


class TestRollbackPlan(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        self.db_path = str(Path(self.tmp.name) / "iam.sqlite")
        self.auth_store = AuthorizationStore(self.db_path)

        # Create an operator who can approve and execute rollbacks
        self.auth_store.bind_role("root", "operator-alice", "operator", "project/proj-a/*")
        # Create a viewer who cannot approve rollbacks
        self.auth_store.bind_role("root", "viewer-bob", "viewer", "project/proj-a/*")

        # Create a release snapshot to roll back to
        self.snapshot = create_release_snapshot(
            scope="project-a",
            workload_id="web",
            artifact_id="sha256:" + "a" * 64,
            config={"image": "nginx:1.25", "replicas": 3},
            target_generation=1,
            created_at=datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc),
            status="DEPLOYED",
            health_status=HealthStatus.HEALTHY,
        )

        # Record that generation 1 was previously healthy
        record_release_health(
            scope="project-a",
            workload_id="web",
            generation=1,
            status=HealthStatus.HEALTHY,
            detail="previous generation healthy",
            observed_at=datetime(2026, 12, 22, 11, 0, tzinfo=timezone.utc),
        )

        reset_default_store()

    def tearDown(self):
        reset_default_store()
        self.tmp.cleanup()

        self.rollback_plan = {
            "plan_id": "rollback-001",
            "scope": "project-a",
            "workload_id": "web",
            "snapshot": self.snapshot,
            "target_generation": 1,
            "target_node_id": "node-a",
            "reason": "Rollback to previous healthy generation",
            "execution_status": "NOT_EXECUTED",
            "approval_required": True,
            "generated_by_principal_id": "system",
            "generated_at": datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc).isoformat(),
        }

    def tearDown(self):
        reset_default_store()
        self.tmp.cleanup()

    def test_create_rollback_plan(self):
        plan = create_rollback_plan(
            scope="project-a",
            workload_id="web",
            snapshot=self.snapshot,
            target_generation=1,
            target_node_id="node-a",
            reason="Rollback to previous healthy generation",
            generated_by_principal_id="system",
            generated_at=datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc),
        )

        self.assertEqual(plan.scope, "project-a")
        self.assertEqual(plan.workload_id, "web")
        self.assertEqual(plan.target_generation, 1)
        self.assertEqual(plan.target_node_id, "node-a")
        self.assertEqual(plan.execution_status, "NOT_EXECUTED")
        self.assertTrue(plan.approval_required)
        self.assertIsNotNone(plan.plan_id)

    def test_operator_can_approve_rollback_plan(self):
        plan = create_rollback_plan(
            scope="project-a",
            workload_id="web",
            snapshot=self.snapshot,
            target_generation=1,
            target_node_id="node-a",
            reason="Rollback",
            generated_by_principal_id="system",
            generated_at=datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc),
        )

        approval = approve_rollback_plan(
            plan,
            approver_principal_id="operator-alice",
            authorization_store=self.auth_store,
            resource_scope="project/proj-a/*",
        )

        self.assertTrue(approval["approved"])
        self.assertEqual(approval["approved_by"], "operator-alice")

    def test_viewer_cannot_approve_rollback_plan(self):
        plan = create_rollback_plan(
            scope="project-a",
            workload_id="web",
            snapshot=self.snapshot,
            target_generation=1,
            target_node_id="node-a",
            reason="Rollback",
            generated_by_principal_id="system",
            generated_at=datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc),
        )

        with self.assertRaises(AuthorizationError):
            approve_rollback_plan(
                plan,
                approver_principal_id="viewer-bob",
                authorization_store=self.auth_store,
                resource_scope="project/proj-a/*",
            )

    def test_operator_cannot_approve_outside_scope(self):
        plan = create_rollback_plan(
            scope="project-a",
            workload_id="web",
            snapshot=self.snapshot,
            target_generation=1,
            target_node_id="node-a",
            reason="Rollback",
            generated_by_principal_id="system",
            generated_at=datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc),
        )

        with self.assertRaises(AuthorizationError):
            approve_rollback_plan(
                plan,
                approver_principal_id="operator-alice",
                authorization_store=self.auth_store,
                resource_scope="project/proj-b/*",
            )

    def test_self_approval_is_prohibited(self):
        plan = create_rollback_plan(
            scope="project-a",
            workload_id="web",
            snapshot=self.snapshot,
            target_generation=1,
            target_node_id="node-a",
            reason="Rollback",
            generated_by_principal_id="operator-alice",
            generated_at=datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc),
        )

        with self.assertRaises(ValueError):
            approve_rollback_plan(
                plan,
                approver_principal_id="operator-alice",
                authorization_store=self.auth_store,
                resource_scope="project/proj-a/*",
            )

    def test_execution_requires_control_plane_authorization(self):
        plan = create_rollback_plan(
            scope="project-a",
            workload_id="web",
            snapshot=self.snapshot,
            target_generation=1,
            target_node_id="node-a",
            reason="Rollback",
            generated_by_principal_id="system",
            generated_at=datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc),
        )
        approve_rollback_plan(
            plan,
            approver_principal_id="operator-alice",
            authorization_store=self.auth_store,
            resource_scope="project/proj-a/*",
        )

        # Execution without authorization should fail
        with self.assertRaises(AuthorizationError):
            execute_rollback_plan(
                plan.plan_id,
                principal_id="viewer-bob",
                authorization_store=self.auth_store,
                resource_scope="project/proj-a/*",
            )

    def test_execution_succeeds_with_valid_authorization(self):
        plan = create_rollback_plan(
            scope="project-a",
            workload_id="web",
            snapshot=self.snapshot,
            target_generation=1,
            target_node_id="node-a",
            reason="Rollback",
            generated_by_principal_id="system",
            generated_at=datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc),
        )
        approve_rollback_plan(
            plan,
            approver_principal_id="operator-alice",
            authorization_store=self.auth_store,
            resource_scope="project/proj-a/*",
        )

        # Execution should succeed with valid authorization
        # (uses mock for actual rollout execution)
        result = execute_rollback_plan(
            plan.plan_id,
            principal_id="operator-alice",
            authorization_store=self.auth_store,
            resource_scope="project/proj-a/*",
        )

        self.assertEqual(result["execution_status"], "SUCCESS")


if __name__ == "__main__":
    unittest.main()
