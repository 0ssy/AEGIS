"""AEGIS modular-monolith control plane."""

from .contracts import Command, Event, LifecycleStage, Ownership, Query, ResourceRef
from .agent_protocol import AcceptedAgentMessage, NodeAgentMessage, NodeAgentTransportBoundary
from .nodes import NodeCapabilities, NodeHealth, NodeRecord, NodeRegistry, NodeTrustState
from .node_store import NodeStateStore
from .orchestrator import AegisControlPlane, ControlPlaneResult
from .placement import (
    DeterministicScheduler,
    DispatchResult,
    MultiNodeOrchestrator,
    NodeLocalState,
    NodeLocalStateBoundary,
    PlacementDecision,
    ReconcileAction,
    WorkloadSpec,
)
from .secure_transport import (
    AgentCredential,
    HmacEnvelopeSigner,
    InMemoryCredentialProvider,
    NodeAgentTransport,
    ReplayGuard,
    SecureNodeAgentTransport,
    SignedAgentEnvelope,
    new_credential,
)
from .durable_scheduler import (
    ControllerLease,
    DurableDispatch,
    DurableSchedulerStore,
    FencingError,
    LeaseBusyError,
    WorkloadLease,
)
from .reconciler import reconcile
from .state import ActualState, DesiredState, Drift, ResourceState

__all__ = [
    "AcceptedAgentMessage",
    "ActualState",
    "AgentCredential",
    "AegisControlPlane",
    "Command",
    "ControlPlaneResult",
    "ControllerLease",
    "DeterministicScheduler",
    "DurableDispatch",
    "DurableSchedulerStore",
    "DesiredState",
    "DispatchResult",
    "Drift",
    "Event",
    "FencingError",
    "HmacEnvelopeSigner",
    "InMemoryCredentialProvider",
    "LifecycleStage",
    "LeaseBusyError",
    "NodeAgentMessage",
    "NodeAgentTransport",
    "NodeAgentTransportBoundary",
    "NodeCapabilities",
    "NodeHealth",
    "NodeLocalState",
    "NodeLocalStateBoundary",
    "NodeRecord",
    "NodeRegistry",
    "NodeStateStore",
    "NodeTrustState",
    "Ownership",
    "PlacementDecision",
    "Query",
    "ReconcileAction",
    "ResourceRef",
    "ResourceState",
    "ReplayGuard",
    "SecureNodeAgentTransport",
    "SignedAgentEnvelope",
    "MultiNodeOrchestrator",
    "WorkloadSpec",
    "WorkloadLease",
    "new_credential",
    "reconcile",
]
