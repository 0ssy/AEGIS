"""Durable persistence for the provider-neutral node registry.

This module persists control-plane node records so a restart does not erase
trust, ownership, capabilities, or health evidence. It intentionally provides
file-backed state only; encryption, replicated storage, and transactional
multi-process coordination remain deployment concerns.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict
from pathlib import Path
from threading import RLock
from typing import Any, Mapping

from .contracts import CONTRACT_VERSION, Ownership
from .nodes import NodeCapabilities, NodeHealth, NodeRecord, NodeRegistry, NodeTrustState


class NodeStateStore:
    """Persist and restore a :class:`NodeRegistry` using a versioned JSON file."""

    SCHEMA_VERSION = "1.0"

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)

    def save(self, registry: NodeRegistry) -> None:
        """Atomically write the current registry snapshot to disk."""
        payload = {
            "schema_version": self.SCHEMA_VERSION,
            "contract_version": CONTRACT_VERSION,
            "nodes": [self._encode_node(node) for node in registry.list()],
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{self.path.name}.",
            suffix=".tmp",
            dir=self.path.parent,
            text=True,
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, sort_keys=True, indent=2)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_name, self.path)
        finally:
            if os.path.exists(temporary_name):
                os.unlink(temporary_name)

    def open_registry(self) -> "PersistentNodeRegistry":
        """Open a registry that persists each accepted mutation atomically."""
        return PersistentNodeRegistry(self)

    def load(self) -> NodeRegistry:
        """Load a registry snapshot, rejecting unsupported or malformed state."""
        try:
            with self.path.open("r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except FileNotFoundError:
            return NodeRegistry()
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"unable to load node state from {self.path}") from exc

        if not isinstance(payload, dict):
            raise ValueError("node state payload must be an object")
        if payload.get("schema_version") != self.SCHEMA_VERSION:
            raise ValueError("unsupported node state schema version")
        raw_nodes = payload.get("nodes")
        if not isinstance(raw_nodes, list):
            raise ValueError("node state payload must contain a nodes list")

        registry = NodeRegistry()
        for raw_node in raw_nodes:
            registry.restore(self._decode_node(raw_node))
        return registry

    @staticmethod
    def _encode_node(node: NodeRecord) -> dict[str, Any]:
        encoded = asdict(node)
        encoded["ownership"] = node.ownership.value
        encoded["trust_state"] = node.trust_state.value
        encoded["health"] = node.health.value
        encoded["capabilities"] = asdict(node.capabilities)
        encoded["capabilities"]["runtimes"] = list(node.capabilities.runtimes)
        return encoded

    @staticmethod
    def _decode_node(raw: Mapping[str, Any]) -> NodeRecord:
        try:
            capabilities_raw = raw["capabilities"]
            if not isinstance(capabilities_raw, Mapping):
                raise TypeError("capabilities must be an object")
            capabilities = NodeCapabilities(
                operating_system=str(capabilities_raw["operating_system"]),
                architecture=str(capabilities_raw.get("architecture", "unknown")),
                cpu_cores=int(capabilities_raw.get("cpu_cores", 0)),
                memory_mb=int(capabilities_raw.get("memory_mb", 0)),
                disk_gb=int(capabilities_raw.get("disk_gb", 0)),
                runtimes=tuple(str(item) for item in capabilities_raw.get("runtimes", [])),
                labels=dict(capabilities_raw.get("labels", {})),
            )
            return NodeRecord(
                node_id=str(raw["node_id"]),
                identity_fingerprint=str(raw["identity_fingerprint"]),
                capabilities=capabilities,
                ownership=Ownership(str(raw.get("ownership", Ownership.EXTERNAL.value))),
                trust_state=NodeTrustState(str(raw.get("trust_state", NodeTrustState.PENDING.value))),
                # A heartbeat proves liveness only at its observation time.
                # Never restore ONLINE across a control-plane restart.
                health=(
                    NodeHealth.OFFLINE
                    if str(raw.get("health", NodeHealth.UNKNOWN.value)) == NodeHealth.ONLINE.value
                    else NodeHealth(str(raw.get("health", NodeHealth.UNKNOWN.value)))
                ),
                last_heartbeat=raw.get("last_heartbeat"),
                generation=int(raw.get("generation", 0)),
                metadata=dict(raw.get("metadata", {})),
                contract_version=str(raw.get("contract_version", CONTRACT_VERSION)),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("malformed node state record") from exc



class PersistentNodeRegistry:
    """NodeRegistry-compatible facade that commits mutations before publishing them.

    Each mutation is applied to a staged registry snapshot. The new snapshot
    becomes visible only after the atomic state-store write succeeds, so a
    failed persistence operation cannot leave memory claiming a change that
    was not committed to disk.
    """

    def __init__(self, store: NodeStateStore, registry: NodeRegistry | None = None) -> None:
        self._store = store
        self._registry = registry if registry is not None else store.load()
        self._lock = RLock()

    def _mutate(self, operation: str, *args: Any, **kwargs: Any) -> NodeRecord:
        with self._lock:
            staged = NodeRegistry()
            for record in self._registry.list():
                staged.restore(record)
            result = getattr(staged, operation)(*args, **kwargs)
            self._store.save(staged)
            self._registry = staged
            return result

    def register(self, *args: Any, **kwargs: Any) -> NodeRecord:
        return self._mutate("register", *args, **kwargs)

    def approve(self, node_id: str) -> NodeRecord:
        return self._mutate("approve", node_id)

    def revoke(self, node_id: str) -> NodeRecord:
        return self._mutate("revoke", node_id)

    def heartbeat(
        self, node_id: str, *, identity_fingerprint: str,
        resource_usage: Optional[Mapping[str, Any]] = None,
    ) -> NodeRecord:
        return self._mutate(
            "heartbeat", node_id,
            identity_fingerprint=identity_fingerprint,
            resource_usage=resource_usage,
        )

    def mark_offline(self, node_id: str) -> NodeRecord:
        return self._mutate("mark_offline", node_id)

    def get(self, node_id: str) -> NodeRecord:
        with self._lock:
            return self._registry.get(node_id)

    def list(self) -> tuple[NodeRecord, ...]:
        with self._lock:
            return self._registry.list()
