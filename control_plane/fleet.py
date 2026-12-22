"""Durable node-fleet membership and trust-gated heartbeat integration.

The fleet layer joins persistent node membership to the authenticated heartbeat
receiver. A valid HMAC credential is necessary but not sufficient: the node
must also be registered, explicitly trusted, and bound to the registered
credential fingerprint before its heartbeat can update health or actual state.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import math
import threading
from typing import Any

from .node_store import NodeStateStore, PersistentNodeRegistry
from .nodes import NodeCapabilities, NodeHealth, NodeRecord, NodeTrustState
from .remote_agent_transport import SignedAcknowledgementEnvelope, SignedHeartbeatEnvelope
from .secure_transport import CredentialProvider


class NodeFleetError(RuntimeError):
    """A node-fleet operation cannot be completed safely."""


class NodeFleet:
    """Persistent node membership, explicit trust, and liveness management.

    Credential fingerprints are SHA-256 hashes of the node's HMAC secret.
    They bind a registered node identity to a particular credential, but are
    not a replacement for certificate subject/SAN validation or PKI enrollment.
    """

    def __init__(self, store: NodeStateStore):
        if not isinstance(store, NodeStateStore):
            raise TypeError("store must be a NodeStateStore")
        self.store = store
        self._registry: PersistentNodeRegistry = store.open_registry()
        self._lock = threading.RLock()

    @staticmethod
    def credential_fingerprint(secret: bytes) -> str:
        if not isinstance(secret, bytes) or not secret:
            raise ValueError("credential secret must be non-empty bytes")
        return hashlib.sha256(secret).hexdigest()

    @property
    def placement_registry(self) -> PersistentNodeRegistry:
        """Read-only registry interface consumed by deterministic placement."""
        return self._registry

    def register(
        self,
        *,
        node_id: str,
        credential_secret: bytes,
        capabilities: NodeCapabilities,
        metadata: dict[str, Any] | None = None,
    ) -> NodeRecord:
        fingerprint = self.credential_fingerprint(credential_secret)
        with self._lock:
            return self._registry.register(
                fingerprint, capabilities, node_id=node_id, metadata=metadata,
            )

    def approve(self, node_id: str) -> NodeRecord:
        with self._lock:
            return self._registry.approve(node_id)

    def revoke(self, node_id: str) -> NodeRecord:
        with self._lock:
            return self._registry.revoke(node_id)

    def get(self, node_id: str) -> NodeRecord:
        with self._lock:
            return self._registry.get(node_id)

    def list(self) -> tuple[NodeRecord, ...]:
        with self._lock:
            return self._registry.list()

    def receive_heartbeat(
        self, envelope: SignedHeartbeatEnvelope, *,
        credentials: CredentialProvider, receiver: Any,
    ):
        """Validate fleet trust before accepting heartbeat or actual-state data."""
        node_id = envelope.heartbeat.node_id
        credential = credentials.get(node_id, envelope.key_id)
        if credential.node_id != node_id:
            raise PermissionError("heartbeat credential identity mismatch")
        fingerprint = self.credential_fingerprint(credential.secret)
        with self._lock:
            record = self._registry.get(node_id)
            if record.trust_state != NodeTrustState.TRUSTED:
                raise PermissionError("node is not trusted by the AEGIS fleet")
            if record.identity_fingerprint != fingerprint:
                raise PermissionError("node credential fingerprint does not match registration")
            # Hold the fleet lock across receiver persistence and membership
            # mutation so a concurrent revoke cannot race an accepted heartbeat.
            receipt = receiver.receive(envelope)
            self._registry.heartbeat(
                node_id,
                identity_fingerprint=fingerprint,
                resource_usage=(envelope.heartbeat.health or {}).get("resource_usage"),
            )
            return receipt


    def receive_acknowledgement(
        self, envelope: SignedAcknowledgementEnvelope, *,
        credentials: CredentialProvider, receiver: Any,
    ):
        """Accept terminal execution evidence only from a trusted live node."""
        node_id = envelope.acknowledgement.node_id
        credential = credentials.get(node_id, envelope.key_id)
        if credential.node_id != node_id:
            raise PermissionError("acknowledgement credential identity mismatch")
        fingerprint = self.credential_fingerprint(credential.secret)
        with self._lock:
            record = self._registry.get(node_id)
            if record.trust_state != NodeTrustState.TRUSTED:
                raise PermissionError("node is not trusted by the AEGIS fleet")
            if record.identity_fingerprint != fingerprint:
                raise PermissionError("node credential fingerprint does not match registration")
            return receiver.receive(envelope)

    def mark_stale_offline(
        self, *, timeout_seconds: float, now: datetime | None = None,
    ) -> tuple[str, ...]:
        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool) or timeout_seconds < 0
        ):
            raise ValueError("timeout_seconds must be non-negative")
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        current = current.astimezone(timezone.utc)
        changed = []
        with self._lock:
            for record in self._registry.list():
                if record.trust_state != NodeTrustState.TRUSTED:
                    continue
                if record.health != NodeHealth.ONLINE or not record.last_heartbeat:
                    continue
                sent_at = datetime.fromisoformat(record.last_heartbeat)
                if sent_at.tzinfo is None:
                    raise NodeFleetError("persisted node heartbeat has no timezone")
                if (current - sent_at.astimezone(timezone.utc)).total_seconds() > timeout_seconds:
                    self._registry.mark_offline(record.node_id)
                    changed.append(record.node_id)
        return tuple(changed)


class FleetHeartbeatReceiver:
    """Adapter for the mTLS heartbeat HTTP server with fleet trust enforcement.

    Pass this object as the receiver to ControlPlaneHeartbeatHTTPServer. It
    ensures pending, revoked, or credential-mismatched nodes are rejected
    before the underlying receiver can persist heartbeat or actual-state data.
    """

    def __init__(
        self, *, fleet: NodeFleet, credentials: CredentialProvider, receiver: Any,
    ):
        self.fleet = fleet
        self.credentials = credentials
        self.receiver = receiver

    def receive(self, envelope: SignedHeartbeatEnvelope):
        return self.fleet.receive_heartbeat(
            envelope, credentials=self.credentials, receiver=self.receiver,
        )


class NodeFleetMonitor:
    """Supervisor-neutral liveness sweeper for persistent fleet membership."""

    def __init__(
        self, fleet: NodeFleet, *, heartbeat_timeout_seconds: float = 45.0,
        interval_seconds: float = 5.0,
        on_offline: Any = None,
    ):
        for name, value in (
            ("heartbeat_timeout_seconds", heartbeat_timeout_seconds),
            ("interval_seconds", interval_seconds),
        ):
            if (
                not isinstance(value, (int, float)) or isinstance(value, bool)
                or not math.isfinite(value) or value <= 0
            ):
                raise ValueError(f"{name} must be finite and positive")
        if on_offline is not None and not callable(on_offline):
            raise ValueError("on_offline must be callable")
        self.fleet = fleet
        self.heartbeat_timeout_seconds = float(heartbeat_timeout_seconds)
        self.interval_seconds = float(interval_seconds)
        self.on_offline = on_offline

    def run_once(self, *, now: datetime | None = None) -> tuple[str, ...]:
        changed = self.fleet.mark_stale_offline(
            timeout_seconds=self.heartbeat_timeout_seconds, now=now,
        )
        if self.on_offline is not None:
            for node_id in changed:
                self.on_offline(node_id)
        return changed

    def run_forever(self, stop_event: threading.Event) -> None:
        if not isinstance(stop_event, threading.Event):
            raise TypeError("stop_event must be a threading.Event")
        while not stop_event.is_set():
            self.run_once()
            stop_event.wait(self.interval_seconds)


class FleetAcknowledgementReceiver:
    """Adapter for mTLS acknowledgement HTTP with fleet trust enforcement."""

    def __init__(
        self, *, fleet: NodeFleet, credentials: CredentialProvider, receiver: Any,
    ):
        self.fleet = fleet
        self.credentials = credentials
        self.receiver = receiver

    def receive(self, envelope: SignedAcknowledgementEnvelope):
        return self.fleet.receive_acknowledgement(
            envelope, credentials=self.credentials, receiver=self.receiver,
        )
