import os
import unittest
from unittest.mock import patch

from control_plane.contracts import Command, Event, LifecycleStage, Ownership, ResourceRef, event_from
from control_plane.orchestrator import AegisControlPlane
from intelligence.ai_advisor import AIAdvisor


class TestContracts(unittest.TestCase):
    def test_contracts_have_stable_version_and_identifiers(self):
        resource = ResourceRef("host-1", "compute", ownership=Ownership.ADOPTED)
        command = Command(
            name="Inspect",
            payload={"resource": "host-1"},
            target=resource,
            authorization={"policy": "read-only"},
        )
        event = Event(
            event_type="Observed",
            payload={"count": 1},
            stage=LifecycleStage.OBSERVE,
        )

        self.assertEqual(command.contract_version, "1.1")
        self.assertEqual(event.contract_version, "1.1")
        self.assertTrue(command.command_id)
        self.assertTrue(command.idempotency_key)
        self.assertTrue(command.correlation_id)
        self.assertEqual(command.target, resource)
        self.assertEqual(command.authorization["policy"], "read-only")
        self.assertTrue(event.event_id)
        self.assertTrue(event.correlation_id)
        self.assertEqual(resource.ownership, Ownership.ADOPTED)

    def test_event_from_preserves_trace_context(self):
        event = event_from(
            LifecycleStage.ACT,
            "ActionRequested",
            correlation_id="trace-1",
            causation_id="command-1",
            action="restart",
        )

        self.assertEqual(event.correlation_id, "trace-1")
        self.assertEqual(event.causation_id, "command-1")
        self.assertEqual(event.payload["action"], "restart")


class TestAIAdvisor(unittest.TestCase):
    def test_disabled_advisor_is_local_and_preserves_hypotheses(self):
        with patch.dict(os.environ, {"AEGIS_AI_ENABLED": "0"}, clear=False):
            advisory = AIAdvisor().advise(
                {"incident_id": "incident-1"},
                {"hypotheses": [{"rule_id": "RULE-1"}]},
            )

        self.assertEqual(advisory.provider, "deterministic")
        self.assertEqual(len(advisory.hypotheses), 1)
        self.assertIn("Deterministic", advisory.summary)


class TestControlPlane(unittest.TestCase):
    @patch("control_plane.orchestrator.remediation_engine.generate_plan")
    @patch("control_plane.orchestrator.root_cause_analyzer.analyze_incident")
    @patch("control_plane.orchestrator.incident_correlator.build_incident")
    @patch("control_plane.orchestrator.incident_correlator.correlate_events")
    @patch("control_plane.orchestrator.anomaly_detector.filter_new_anomalies")
    @patch("control_plane.orchestrator.anomaly_detector.detect_sustained_anomalies")
    def test_process_emits_lifecycle_and_creates_plan(
        self,
        detect,
        filter_new,
        correlate,
        build,
        analyze,
        generate,
    ):
        event = {"event_id": "event-1", "machine": "HOST", "resource": "memory"}
        incident = {
            "incident_id": "incident-1",
            "machine": "HOST",
            "severity": "MEDIUM",
            "affected_resources": ["memory"],
        }
        analysis = {"incident_id": "incident-1", "hypotheses": []}
        plan = {
            "plan_id": "plan-1",
            "incident_id": "incident-1",
            "approval_required": True,
            "recommendations": [],
        }
        detect.return_value = [event]
        filter_new.return_value = [event]
        correlate.return_value = [[event]]
        build.return_value = incident
        analyze.return_value = analysis
        generate.return_value = plan

        result = AegisControlPlane().process([{"timestamp": "t"}])

        self.assertEqual(result.incidents, [incident])
        self.assertEqual(result.plans, [plan])
        stages = [event.stage for event in result.events]
        self.assertIn(LifecycleStage.OBSERVE, stages)
        self.assertIn(LifecycleStage.DETECT, stages)
        self.assertIn(LifecycleStage.INVESTIGATE, stages)
        self.assertIn(LifecycleStage.DECIDE, stages)
        self.assertIn(LifecycleStage.PLAN, stages)
        self.assertIn(LifecycleStage.REMEMBER, stages)

    @patch("control_plane.orchestrator.anomaly_detector.filter_new_anomalies", return_value=[])
    @patch("control_plane.orchestrator.anomaly_detector.detect_sustained_anomalies", return_value=[])
    def test_process_without_anomalies_stops_before_action(self, _detect, _filter):
        result = AegisControlPlane().process([])
        self.assertEqual(result.incidents, [])
        self.assertEqual(result.plans, [])
        self.assertEqual(result.events[-1].payload["status"], "NO_INCIDENT")


if __name__ == "__main__":
    unittest.main()
