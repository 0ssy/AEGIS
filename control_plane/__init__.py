"""AEGIS modular-monolith control plane."""

from .contracts import Command, Event, LifecycleStage, Ownership, Query, ResourceRef
from .nodes import NodeCapabilities, NodeHealth, NodeRecord, NodeRegistry, NodeTrustState
from .orchestrator import AegisControlPlane, ControlPlaneResult
from .reconciler import reconcile
from .state import ActualState, DesiredState, Drift, ResourceState

__all__ = [
    "ActualState",
    "AegisControlPlane",
    "Command",
    "ControlPlaneResult",
    "DesiredState",
    "Drift",
    "Event",
    "LifecycleStage",
    "NodeCapabilities",
    "NodeHealth",
    "NodeRecord",
    "NodeRegistry",
    "NodeTrustState",
    "Ownership",
    "Query",
    "ResourceRef",
    "ResourceState",
    "reconcile",
]
