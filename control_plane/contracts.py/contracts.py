"""Stable contracts shared by the AEGIS control-plane modules.

The contracts are intentionally provider-neutral. They let the local-first
implementation and future cloud adapters exchange commands and events without
coupling the control plane to a particular queue, database, or infrastructure
provider.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping
import uuid


CONTRACT_VERSION = "1.0"


class LifecycleStage(str, Enum):
    OBSERVE = "OBSERVE"
    NORMALIZE = "NORMALIZE"
    DETECT = "DETECT"
    INVESTIGATE = "INVESTIGATE"
    DECIDE = "DECIDE"
    PLAN = "PLAN"
    AUTHORIZE = "AUTHORIZE"
    ACT = "ACT"
    VERIFY = "VERIFY"
    REMEMBER = "REMEMBER"


class Ownership(str, Enum):
    AEGIS = "AEGIS"
    EXTERNAL = "EXTERNAL"
    ADOPTED = "ADOPTED"


@dataclass(frozen=True)
class ResourceRef:
    """A resource reference with explicit ownership semantics."""

    resource_id: str
    resource_type: str
    provider: str = "local"
    ownership: Ownership = Ownership.EXTERNAL
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Command:
    """A request for a state-changing operation."""

    name: str
    payload: Mapping[str, Any]
    actor: str = "AEGIS_CONTROL_PLANE"
    command_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    contract_version: str = CONTRACT_VERSION
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


@dataclass(frozen=True)
class Event:
    """An immutable fact emitted by a lifecycle stage."""

    event_type: str
    payload: Mapping[str, Any]
    stage: LifecycleStage
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    contract_version: str = CONTRACT_VERSION
    occurred_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


@dataclass(frozen=True)
class Query:
    """A read-only request against a logical AEGIS data system."""

    name: str
    parameters: Mapping[str, Any] = field(default_factory=dict)
    query_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    contract_version: str = CONTRACT_VERSION


def event_from(stage: LifecycleStage, event_type: str, **payload: Any) -> Event:
    """Build an event while keeping event construction uniform."""

    return Event(event_type=event_type, payload=payload, stage=stage)
