import tempfile
import unittest
from pathlib import Path

from intelligence.operations_intelligence import IntelligenceError, OperationalEvidenceStore


class SLOEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = OperationalEvidenceStore(str(Path(self.tmp.name) / "evidence.sqlite"))
        self.now = 2_000_000_000.0

    def tearDown(self):
        self.tmp.cleanup()

    def test_evaluates_availability_and_error_budget(self):
        self.store.record("project-a", "sli", {"good_events": 999, "total_events": 1000}, observed_at=self.now - 30)
        result = self.store.evaluate_slo("project-a", 0.999, 3600, now=self.now)
        self.assertEqual(result["status"], "MET")
        self.assertEqual(result["availability"], 0.999)
        self.assertEqual(result["error_budget_consumed"], 1.0)
        self.assertEqual(result["authority"], "ADVISORY_ONLY")

    def test_reports_breach_when_error_budget_is_exceeded(self):
        self.store.record("project-a", "sli", {"good_events": 998, "total_events": 1000}, observed_at=self.now - 30)
        result = self.store.evaluate_slo("project-a", 0.999, 3600, now=self.now)
        self.assertEqual(result["status"], "BREACHED")
        self.assertEqual(result["error_budget_remaining"], 0.0)

    def test_excludes_out_of_window_evidence(self):
        self.store.record("project-a", "sli", {"good_events": 1, "total_events": 1}, observed_at=self.now - 7200)
        result = self.store.evaluate_slo("project-a", 0.99, 3600, now=self.now)
        self.assertEqual(result["status"], "NO_DATA")

    def test_rejects_invalid_counters(self):
        self.store.record("project-a", "sli", {"good_events": 5, "total_events": 4}, observed_at=self.now - 1)
        with self.assertRaisesRegex(IntelligenceError, "invalid"):
            self.store.evaluate_slo("project-a", 0.99, 3600, now=self.now)

    def test_capacity_forecast_projects_declining_free_memory(self):
        for offset, free in ((-300, 800), (-200, 600), (-100, 400)):
            self.store.record("node/n1", "capacity", {
                "resource_usage": {"memory_total_mb": 1000, "memory_available_mb": free}
            }, observed_at=self.now + offset)
        result = self.store.forecast_capacity("node/n1", 300, lookback_seconds=3600, now=self.now)
        self.assertEqual(result["status"], "AVAILABLE")
        self.assertLess(result["forecasts"]["memory_free_ratio"]["predicted"], 0.4)
        self.assertEqual(result["authority"], "ADVISORY_ONLY")

    def test_capacity_forecast_requires_minimum_telemetry(self):
        self.store.record("node/n1", "capacity", {
            "resource_usage": {"memory_total_mb": 1000, "memory_available_mb": 900}
        }, observed_at=self.now - 10)
        result = self.store.forecast_capacity("node/n1", 300, now=self.now)
        self.assertEqual(result["status"], "INSUFFICIENT_DATA")

    def test_filters_slo_by_service_id(self):
        self.store.record("project-a", "sli", {"service_id":"checkout","good_events":90,"total_events":100}, observed_at=self.now - 10)
        self.store.record("project-a", "sli", {"service_id":"payments","good_events":100,"total_events":100}, observed_at=self.now - 10)
        result = self.store.evaluate_slo("project-a", 0.95, 3600, now=self.now, service_id="checkout")
        self.assertEqual(result["total_events"], 100)
        self.assertEqual(result["availability"], 0.9)
        self.assertEqual(result["status"], "BREACHED")

    def test_rejects_invalid_target_and_window(self):
        for target, window in ((1.0, 3600), (0.99, 30), (float("nan"), 3600)):
            with self.subTest(target=target, window=window), self.assertRaises(ValueError):
                self.store.evaluate_slo("project-a", target, window, now=self.now)


if __name__ == "__main__":
    unittest.main()
