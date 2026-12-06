"""Desired and observed state contracts for the AEGIS control plane.

The envelopes are provider-neutral and deliberately describe state only. They
make reconciliation evidence explicit without coupling AEGIS to a deployment
engine or provider API.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping
import uuid

from .contracts import CONTRACT_VERSION, ResourceRef


@dataclass(frozen=True)
class ResourceState:
    """A resource identity paired with its declarative state."""

    resource: ResourceRef
    spec: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class DesiredState:
    """The control plane's intended state for a scope."""

    resources: tuple[ResourceState, ...] = ()
    scope: str = "default"
    state_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    contract_version: str = CONTRACT_VERSION
    observed_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


@dataclass(frozen=True)
class ActualState:
    """The latest state observed from an execution plane or provider."""

    resources: tuple[ResourceState, ...] = ()
    scope: str = "default"
    state_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    contract_version: str = CONTRACT_VERSION
    observed_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


@dataclass(frozen=True)
class Drift:
    """A non-mutating reconciliation result for one resource."""

    resource: ResourceRef
    kind: str
    desired: Mapping[str, Any] = field(default_factory=dict)
    actual: Mapping[str, Any] = field(default_factory=dict)
    scope: str = "default"
    correlation_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    contract_version: str = CONTRACT_VERSION

    @property
    def is_drifted(self) -> bool:
        return self.kind != "IN_SYNC"
