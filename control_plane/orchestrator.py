"""Local-first AEGIS control-plane orchestration.

This module composes the existing repository modules without replacing them.
It makes the lifecycle explicit and emits immutable events for each stage.
"""

from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional

from intelligence.ai_advisor import AIAdvisor
from intelligence import anomaly_detector, incident_correlator, root_cause_analyzer
from remediation import approval_controller, execution_engine, remediation_engine

from .contracts import Event, LifecycleStage, event_from


@dataclass
class ControlPlaneResult:
    telemetry: list[Mapping[str, Any]] = field(default_factory=list)
    anomalies: list[Mapping[str, Any]] = field(default_factory=list)
    incidents: list[Mapping[str, Any]] = field(default_factory=list)
    analyses: list[Mapping[str, Any]] = field(default_factory=list)
    plans: list[Mapping[str, Any]] = field(default_factory=list)
    advisories: list[Mapping[str, Any]] = field(default_factory=list)
    events: list[Event] = field(default_factory=list)


class AegisControlPlane:
    """Compose detection, investigation, planning, and controlled action."""

    def __init__(self, advisor: Optional[AIAdvisor] = None, event_sink: Optional[Callable[[Event], None]] = None):
        self.advisor = advisor or AIAdvisor()
        self.event_sink = event_sink

    def _emit(self, result: ControlPlaneResult, stage: LifecycleStage, event_type: str, **payload: Any) -> None:
        event = event_from(stage, event_type, **payload)
        result.events.append(event)
        if self.event_sink:
            self.event_sink(event)

    def process(self, telemetry: list[Mapping[str, Any]]) -> ControlPlaneResult:
        """Run non-destructive stages through planning and AI advisory."""
        result = ControlPlaneResult(telemetry=list(telemetry))
        self._emit(result, LifecycleStage.OBSERVE, "TelemetryObserved", count=len(telemetry))
        self._emit(result, LifecycleStage.NORMALIZE, "TelemetryNormalized", count=len(telemetry))

        detected = anomaly_detector.detect_sustained_anomalies(telemetry)
        result.anomalies = anomaly_detector.filter_new_anomalies(detected)
        anomaly_detector.save_anomalies(result.anomalies)
        self._emit(result, LifecycleStage.DETECT, "AnomaliesDetected", count=len(result.anomalies))

        if not result.anomalies:
            self._emit(result, LifecycleStage.REMEMBER, "PipelineRemembered", status="NO_INCIDENT")
            return result

        groups = incident_correlator.correlate_events(result.anomalies)
        result.incidents = [incident_correlator.build_incident(group) for group in groups]
        incident_correlator.save_incidents(result.incidents)
        self._emit(result, LifecycleStage.INVESTIGATE, "IncidentsCorrelated", count=len(result.incidents))

        for incident in result.incidents:
            analysis = root_cause_analyzer.analyze_incident(incident, telemetry)
            result.analyses.append(analysis)
            root_cause_analyzer.save_analysis(analysis)
            advisory = self.advisor.advise(incident, analysis)
            result.advisories.append(advisory.as_dict())
            self._emit(result, LifecycleStage.INVESTIGATE, "RootCauseAnalyzed", incident_id=incident["incident_id"], hypotheses=len(analysis.get("hypotheses", [])))
            self._emit(result, LifecycleStage.DECIDE, "AdvisoryProduced", incident_id=incident["incident_id"], provider=advisory.provider)
            plan = remediation_engine.generate_plan(incident, analysis)
            result.plans.append(plan)
            remediation_engine.save_plan(plan)
            self._emit(result, LifecycleStage.PLAN, "RemediationPlanned", plan_id=plan["plan_id"], approval_required=plan["approval_required"])

        self._emit(result, LifecycleStage.REMEMBER, "PipelineRemembered", status="PLANS_READY")
        return result

    def authorize_and_act(self, plan: Mapping[str, Any], approved: bool) -> Optional[Mapping[str, Any]]:
        """Apply authorization and execution through the existing safety gates."""
        if not approved:
            return None
        approval_controller.record_approval(dict(plan))
        return execution_engine.execute_plan(plan["plan_id"])
