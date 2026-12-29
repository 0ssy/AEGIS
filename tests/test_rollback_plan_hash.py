import hashlib
import json
import unittest
from dataclasses import replace
from datetime import datetime, timezone

from control_plane.release_snapshot import create_release_snapshot
from control_plane.release_health import HealthStatus
from control_plane.rollback_plan import (
    RollbackPlan,
    create_rollback_plan,
    compute_rollback_plan_hash,
    verify_rollback_plan_hash,
    reset_default_store,
)


class TestRollbackPlanHash(unittest.TestCase):

    def setUp(self):
        self.tmp_dir = None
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
        reset_default_store()

    def tearDown(self):
        reset_default_store()

    def test_compute_rollback_plan_hash_is_deterministic(self):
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

        hash1 = compute_rollback_plan_hash(plan)
        hash2 = compute_rollback_plan_hash(plan)
        self.assertEqual(hash1, hash2)
        self.assertEqual(len(hash1), 64)

    def test_verify_rollback_plan_hash_passes_for_untampered_plan(self):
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

        # Plan hash should be computed at creation time
        self.assertIsNotNone(plan.plan_hash)
        self.assertTrue(verify_rollback_plan_hash(plan))

    def test_verify_rollback_plan_hash_fails_on_tampering(self):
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

        # Tamper with the reason while keeping the same plan_hash
        tampered = replace(plan, reason="MALICIOUS_CHANGE")
        self.assertFalse(verify_rollback_plan_hash(tampered))

    def test_verify_rollback_plan_hash_fails_when_hash_missing(self):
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

        tampered = replace(plan, plan_hash=None)
        self.assertFalse(verify_rollback_plan_hash(tampered))

    def test_verify_rollback_plan_hash_fails_when_hash_empty(self):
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

        tampered = replace(plan, plan_hash="")
        self.assertFalse(verify_rollback_plan_hash(tampered))

    def test_compute_rollback_plan_hash_excludes_plan_hash_field(self):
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

        # Compute hash without plan_hash field
        hash_without_field = compute_rollback_plan_hash(plan)
        # The hash stored in plan.plan_hash should match
        self.assertEqual(hash_without_field, plan.plan_hash)

    def test_plan_hash_changes_on_scope_change(self):
        plan1 = create_rollback_plan(
            scope="project-a",
            workload_id="web",
            snapshot=self.snapshot,
            target_generation=1,
            target_node_id="node-a",
            reason="Rollback",
            generated_by_principal_id="system",
            generated_at=datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc),
        )
        plan2 = create_rollback_plan(
            scope="project-b",
            workload_id="web",
            snapshot=self.snapshot,
            target_generation=1,
            target_node_id="node-a",
            reason="Rollback",
            generated_by_principal_id="system",
            generated_at=datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc),
        )

        self.assertNotEqual(plan1.plan_hash, plan2.plan_hash)


if __name__ == "__main__":
    unittest.main()
