import unittest
from datetime import datetime, timedelta, timezone

from control_plane.release_health import (
    ReleaseHealthRecord,
    record_release_health,
    reset_default_store,
    verify_previously_healthy,
    get_release_health_history,
    HealthStatus,
)


class TestReleaseHealth(unittest.TestCase):

    def setUp(self):
        self.scope = "project-a"
        self.workload_id = "web"
        self.target_generation = 2
        self.now = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
        reset_default_store()

    def tearDown(self):
        reset_default_store()

    def test_record_and_verify_healthy_release(self):
        record_release_health(
            scope=self.scope,
            workload_id=self.workload_id,
            generation=self.target_generation,
            status=HealthStatus.HEALTHY,
            detail="all instances passing readiness probe",
            observed_at=self.now,
        )

        self.assertTrue(
            verify_previously_healthy(
                scope=self.scope,
                workload_id=self.workload_id,
                generation=self.target_generation,
                as_of=self.now,
            )
        )

    def test_verify_previously_healthy_fails_for_unhealthy_release(self):
        record_release_health(
            scope=self.scope,
            workload_id=self.workload_id,
            generation=self.target_generation,
            status=HealthStatus.UNHEALTHY,
            detail="readiness probe failed",
            observed_at=self.now,
        )

        self.assertFalse(
            verify_previously_healthy(
                scope=self.scope,
                workload_id=self.workload_id,
                generation=self.target_generation,
                as_of=self.now,
            )
        )

    def test_verify_previously_healthy_fails_for_different_generation(self):
        record_release_health(
            scope=self.scope,
            workload_id=self.workload_id,
            generation=1,
            status=HealthStatus.HEALTHY,
            detail="previous generation healthy",
            observed_at=self.now,
        )

        self.assertFalse(
            verify_previously_healthy(
                scope=self.scope,
                workload_id=self.workload_id,
                generation=2,
                as_of=self.now,
            )
        )

    def test_verify_previously_healthy_fails_for_different_scope(self):
        record_release_health(
            scope=self.scope,
            workload_id=self.workload_id,
            generation=self.target_generation,
            status=HealthStatus.HEALTHY,
            detail="healthy",
            observed_at=self.now,
        )

        self.assertFalse(
            verify_previously_healthy(
                scope="project-b",
                workload_id=self.workload_id,
                generation=self.target_generation,
                as_of=self.now,
            )
        )

    def test_verify_previously_healthy_fails_when_no_observations(self):
        self.assertFalse(
            verify_previously_healthy(
                scope=self.scope,
                workload_id=self.workload_id,
                generation=self.target_generation,
                as_of=self.now,
            )
        )

    def test_health_history_returns_observations_in_order(self):
        t1 = self.now
        t2 = self.now + timedelta(minutes=5)
        t3 = self.now + timedelta(minutes=10)

        record_release_health(
            scope=self.scope,
            workload_id=self.workload_id,
            generation=self.target_generation,
            status=HealthStatus.HEALTHY,
            detail="first observation",
            observed_at=t1,
        )
        record_release_health(
            scope=self.scope,
            workload_id=self.workload_id,
            generation=self.target_generation,
            status=HealthStatus.UNHEALTHY,
            detail="second observation",
            observed_at=t2,
        )
        record_release_health(
            scope=self.scope,
            workload_id=self.workload_id,
            generation=self.target_generation,
            status=HealthStatus.HEALTHY,
            detail="third observation",
            observed_at=t3,
        )

        history = get_release_health_history(
            scope=self.scope,
            workload_id=self.workload_id,
            generation=self.target_generation,
        )

        self.assertEqual(len(history), 3)
        self.assertEqual(history[0].status, HealthStatus.HEALTHY)
        self.assertEqual(history[1].status, HealthStatus.UNHEALTHY)
        self.assertEqual(history[2].status, HealthStatus.HEALTHY)

    def test_health_history_is_scoped_by_workload_and_generation(self):
        record_release_health(
            scope=self.scope,
            workload_id="web",
            generation=1,
            status=HealthStatus.HEALTHY,
            detail="web gen 1",
            observed_at=self.now,
        )
        record_release_health(
            scope=self.scope,
            workload_id="api",
            generation=1,
            status=HealthStatus.HEALTHY,
            detail="api gen 1",
            observed_at=self.now,
        )

        web_history = get_release_health_history(
            scope=self.scope, workload_id="web", generation=1
        )
        api_history = get_release_health_history(
            scope=self.scope, workload_id="api", generation=1
        )

        self.assertEqual(len(web_history), 1)
        self.assertEqual(len(api_history), 1)
        self.assertEqual(web_history[0].detail, "web gen 1")
        self.assertEqual(api_history[0].detail, "api gen 1")

    def test_health_status_enum_values(self):
        self.assertEqual(HealthStatus.HEALTHY.value, "HEALTHY")
        self.assertEqual(HealthStatus.UNHEALTHY.value, "UNHEALTHY")
        self.assertEqual(HealthStatus.DEGRADED.value, "DEGRADED")
        self.assertEqual(HealthStatus.UNKNOWN.value, "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
