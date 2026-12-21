"""Compatibility imports for packaged placement and orchestration.

New code should import from :mod:`control_plane.placement`.
"""
from control_plane.placement import (
    DeterministicScheduler,
    DispatchResult,
    MultiNodeOrchestrator,
    NodeLocalState,
    NodeLocalStateBoundary,
    PlacementDecision,
    ReconcileAction,
    WorkloadSpec,
)

__all__ = [
    "DeterministicScheduler", "DispatchResult", "MultiNodeOrchestrator",
    "NodeLocalState", "NodeLocalStateBoundary", "PlacementDecision",
    "ReconcileAction", "WorkloadSpec",
]
