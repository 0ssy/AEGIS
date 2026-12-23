"""Operational intelligence package for AEGIS.

Assessments are evidence-linked and advisory; execution remains behind
independent policy and authorization controls.
"""
from .operations_intelligence import (
    IntelligenceError,
    OperationalAssessment,
    OperationalEvidenceStore,
)

__all__ = ["IntelligenceError", "OperationalAssessment", "OperationalEvidenceStore"]
