import unittest
import json
from remediation.remediation_engine import (
    generate_plan,
    compute_plan_hash,
    verify_plan_hash,
)


class TestRemediationPlanHash(unittest.TestCase):

    def setUp(self):
        self.incident = {
            "incident_id": "incident-001",
            "machine": "IGGY",
            "severity": "MEDIUM",
        }
        self.analysis = {
            "incident_id": "incident-001",
            "hypotheses": [
                {
                    "rule_id": "SUSTAINED_MEMORY_PRESSURE",
                    "confidence": "HIGH",
                    "evidence": {"memory_usage": 95.8},
                }
            ],
        }
        self.plan = generate_plan(self.incident, self.analysis)

    def test_plan_hash_is_deterministic(self):
        hash1 = compute_plan_hash(self.plan)
        hash2 = compute_plan_hash(self.plan)
        self.assertEqual(hash1, hash2)
        self.assertEqual(len(hash1), 64)  # SHA-256 hex

    def test_plan_hash_changes_on_tampering(self):
        original_hash = compute_plan_hash(self.plan)
        tampered = json.loads(json.dumps(self.plan))
        tampered["recommendations"][0]["action"] = "DELETE_SYSTEM_FILES"
        self.assertNotEqual(compute_plan_hash(tampered), original_hash)

    def test_verify_plan_hash_passes_for_untampered_plan(self):
        self.plan["plan_hash"] = compute_plan_hash(self.plan)
        self.assertTrue(verify_plan_hash(self.plan))

    def test_verify_plan_hash_fails_for_tampered_plan(self):
        self.plan["plan_hash"] = compute_plan_hash(self.plan)
        self.plan["recommendations"][0]["action"] = "DELETE_SYSTEM_FILES"
        self.assertFalse(verify_plan_hash(self.plan))

    def test_verify_plan_hash_fails_when_hash_missing(self):
        self.assertFalse(verify_plan_hash(self.plan))

    def test_verify_plan_hash_fails_when_hash_empty(self):
        self.plan["plan_hash"] = ""
        self.assertFalse(verify_plan_hash(self.plan))


if __name__ == "__main__":
    unittest.main()
