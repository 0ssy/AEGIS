"""Node identity and trust foundations for the AEGIS execution plane.

This module intentionally stops at the control-plane boundary. It records
identity and authorization state but does not claim to implement mutual TLS,
credential issuance, or remote command transport.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping, Optional
import uuid

from .contracts import CONTRACT_VERSION, Ownership


class NodeTrustState(str, Enum):
    PENDING = "PENDING"
    TRUSTED = "TRUSTED"
    REVOKED = "REVOKED"


class NodeHealth(str, Enum):
    UNKNOWN = "UNKNOWN"
    ONLINE = "ONLINE"
    OFFLINE = "OFFLINE"


@dataclass(frozen=True)
class NodeCapabilities:
    """Declared node capacity and supported execution features."""

    operating_system: str
    architecture: str = "unknown"
    cpu_cores: int = 0
    memory_mb: int = 0
    disk_gb: int = 0
    runtimes: tuple[str, ...] = ()
    labels: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.operating_system, str) or not self.operating_system.strip():
            raise ValueError("operating_system is required")
        if not isinstance(self.architecture, str) or not self.architecture.strip():
            raise ValueError("architecture must be a non-empty string")
        for name, value in (
            ("cpu_cores", self.cpu_cores),
            ("memory_mb", self.memory_mb),
            ("disk_gb", self.disk_gb),
        ):
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if not isinstance(self.runtimes, tuple) or any(
            not isinstance(item, str) or not item.strip() for item in self.runtimes
        ):
            raise ValueError("runtimes must be a tuple of non-empty strings")
        if not isinstance(self.labels, Mapping) or any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in self.labels.items()
        ):
            raise ValueError("labels must map strings to strings")


@dataclass(frozen=True)
class NodeRecord:
    """A registered machine with explicit trust and health state."""

    node_id: str
    identity_fingerprint: str
    capabilities: NodeCapabilities
    ownership: Ownership = Ownership.EXTERNAL
    trust_state: NodeTrustState = NodeTrustState.PENDING
    health: NodeHealth = NodeHealth.UNKNOWN
    last_heartbeat: Optional[str] = None
    generation: int = 0
    metadata: Mapping[str, Any] = field(default_factory=dict)
    contract_version: str = CONTRACT_VERSION


class NodeRegistry:
    """In-memory registry with fail-closed trust transitions.

    Registration never implies authority. A node must be explicitly approved
    before heartbeats are accepted as trusted health evidence. Revocation is
    terminal for the record and prevents subsequent heartbeats or approval.
    """

    def __init__(self) -> None:
        self._nodes: dict[str, NodeRecord] = {}

    def register(
        self,
        identity_fingerprint: str,
        capabilities: NodeCapabilities,
        *,
        node_id: Optional[str] = None,
        ownership: Ownership = Ownership.EXTERNAL,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> NodeRecord:
        if not identity_fingerprint.strip():
            raise ValueError("identity_fingerprint must not be empty")
        if capabilities.cpu_cores < 0 or capabilities.memory_mb < 0 or capabilities.disk_gb < 0:
            raise ValueError("node capacity values must not be negative")

        assigned_id = node_id or str(uuid.uuid4())
        existing = self._nodes.get(assigned_id)
        if existing and existing.trust_state == NodeTrustState.REVOKED:
            raise PermissionError(f"node {assigned_id!r} has been revoked")
        if existing:
            raise ValueError(f"node {assigned_id!r} is already registered")

        record = NodeRecord(
            node_id=assigned_id,
            identity_fingerprint=identity_fingerprint,
            capabilities=capabilities,
            ownership=ownership,
            metadata=dict(metadata or {}),
        )
        self._nodes[assigned_id] = record
        return record

    def approve(self, node_id: str) -> NodeRecord:
        record = self.get(node_id)
        if record.trust_state == NodeTrustState.REVOKED:
            raise PermissionError(f"node {node_id!r} has been revoked")
        updated = self._replace(record, trust_state=NodeTrustState.TRUSTED)
        self._nodes[node_id] = updated
        return updated

    def revoke(self, node_id: str) -> NodeRecord:
        record = self.get(node_id)
        updated = self._replace(
            record,
            trust_state=NodeTrustState.REVOKED,
            health=NodeHealth.OFFLINE,
        )
        self._nodes[node_id] = updated
        return updated

    def heartbeat(
        self, node_id: str, *, identity_fingerprint: str,
        resource_usage: Optional[Mapping[str, Any]] = None,
    ) -> NodeRecord:
        record = self.get(node_id)
        if record.trust_state != NodeTrustState.TRUSTED:
            raise PermissionError("only trusted nodes may publish health evidence")
        if record.identity_fingerprint != identity_fingerprint:
            raise PermissionError("node identity fingerprint does not match")

        metadata = dict(record.metadata)
        if resource_usage is not None:
            if not isinstance(resource_usage, Mapping):
                raise ValueError("resource_usage must be an object")
            metadata["resource_usage"] = dict(resource_usage)
        updated = self._replace(
            record,
            health=NodeHealth.ONLINE,
            last_heartbeat=datetime.now(timezone.utc).isoformat(),
            generation=record.generation + 1,
            metadata=metadata,
        )
        self._nodes[node_id] = updated
        return updated

    def mark_offline(self, node_id: str) -> NodeRecord:
        record = self.get(node_id)
        updated = self._replace(record, health=NodeHealth.OFFLINE)
        self._nodes[node_id] = updated
        return updated

    def get(self, node_id: str) -> NodeRecord:
        try:
            return self._nodes[node_id]
        except KeyError as exc:
            raise KeyError(f"unknown node {node_id!r}") from exc

    def list(self) -> tuple[NodeRecord, ...]:
        return tuple(self._nodes[node_id] for node_id in sorted(self._nodes))

    def restore(self, record: NodeRecord) -> NodeRecord:
        """Restore one previously persisted record without changing its state."""
        if not record.node_id.strip():
            raise ValueError("node_id must not be empty")
        if not record.identity_fingerprint.strip():
            raise ValueError("identity_fingerprint must not be empty")
        if record.capabilities.cpu_cores < 0 or record.capabilities.memory_mb < 0 or record.capabilities.disk_gb < 0:
            raise ValueError("node capacity values must not be negative")
        if record.node_id in self._nodes:
            raise ValueError(f"node {record.node_id!r} is already registered")
        self._nodes[record.node_id] = record
        return record

    @staticmethod
    def _replace(record: NodeRecord, **changes: Any) -> NodeRecord:
        values = {
            "node_id": record.node_id,
            "identity_fingerprint": record.identity_fingerprint,
            "capabilities": record.capabilities,
            "ownership": record.ownership,
            "trust_state": record.trust_state,
            "health": record.health,
            "last_heartbeat": record.last_heartbeat,
            "generation": record.generation,
            "metadata": record.metadata,
            "contract_version": record.contract_version,
        }
        values.update(changes)
        return NodeRecord(**values)
