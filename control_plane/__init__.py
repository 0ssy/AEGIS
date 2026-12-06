"""AEGIS modular-monolith control plane."""

from .contracts import Command, Event, LifecycleStage, Ownership, Query, ResourceRef
from .agent_protocol import AcceptedAgentMessage, NodeAgentMessage, NodeAgentTransportBoundary
from .nodes import NodeCapabilities, NodeHealth, NodeRecord, NodeRegistry, NodeTrustState
from .node_store import NodeStateStore
from .orchestrator import AegisControlPlane, ControlPlaneResult
from .reconciler import reconcile
from .state import ActualState, DesiredState, Drift, ResourceState

__all__ = [
    "AcceptedAgentMessage",
    "ActualState",
    "AegisControlPlane",
    "Command",
    "ControlPlaneResult",
    "DesiredState",
    "Drift",
    "Event",
    "LifecycleStage",
    "NodeAgentMessage",
    "NodeAgentTransportBoundary",
    "NodeCapabilities",
    "NodeHealth",
    "NodeRecord",
    "NodeRegistry",
    "NodeStateStore",
    "NodeTrustState",
    "Ownership",
    "Query",
    "ResourceRef",
    "ResourceState",
    "reconcile",
]
