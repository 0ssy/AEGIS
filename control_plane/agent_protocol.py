"""Protocol-level boundary for authenticated node-agent messages.

The boundary validates message identity, trust state, contract version, and
idempotency before handing a message to the control plane. It does not open a
socket, implement TLS, issue credentials, or execute commands. A deployment
must supply an authenticator appropriate to its transport.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from .contracts import CONTRACT_VERSION
from .nodes import NodeRegistry, NodeTrustState


@dataclass(frozen=True)
class NodeAgentMessage:
    """A versioned message envelope received from a node agent."""

    message_id: str
    node_id: str
    identity_fingerprint: str
    message_type: str
    payload: Mapping[str, Any] = field(default_factory=dict)
    sequence: int = 0
    contract_version: str = CONTRACT_VERSION
    sent_at: str = ""


@dataclass(frozen=True)
class AcceptedAgentMessage:
    """Evidence that a message passed the control-plane boundary."""

    message: NodeAgentMessage
    accepted_at: str
    verifier: str


class NodeAgentTransportBoundary:
    """Validate node-agent envelopes before downstream processing.

    ``authenticator`` is deliberately injected. Returning ``True`` proves
    only that the configured transport verifier accepted the envelope; this
    class makes no claim about cryptographic strength or wire security.
    """

    def __init__(
        self,
        registry: NodeRegistry,
        authenticator: Callable[[NodeAgentMessage], bool],
        *,
        verifier_name: str = "injected-authenticator",
    ) -> None:
        self.registry = registry
        self.authenticator = authenticator
        self.verifier_name = verifier_name
        self._accepted_message_ids: set[str] = set()
        self._last_sequence: dict[str, int] = {}

    def accept(self, message: NodeAgentMessage) -> AcceptedAgentMessage:
        self._validate_shape(message)
        if message.contract_version != CONTRACT_VERSION:
            raise ValueError("unsupported node-agent contract version")
        if message.message_id in self._accepted_message_ids:
            raise ValueError("duplicate node-agent message")

        node = self.registry.get(message.node_id)
        if node.trust_state != NodeTrustState.TRUSTED:
            raise PermissionError("only trusted nodes may send agent messages")
        if node.identity_fingerprint != message.identity_fingerprint:
            raise PermissionError("node identity fingerprint does not match")
        previous_sequence = self._last_sequence.get(message.node_id, -1)
        if message.sequence <= previous_sequence:
            raise ValueError("node-agent message sequence must increase")
        if not self.authenticator(message):
            raise PermissionError("node-agent authentication failed")

        self._accepted_message_ids.add(message.message_id)
        self._last_sequence[message.node_id] = message.sequence
        return AcceptedAgentMessage(
            message=message,
            accepted_at=datetime.now(timezone.utc).isoformat(),
            verifier=self.verifier_name,
        )

    @staticmethod
    def _validate_shape(message: NodeAgentMessage) -> None:
        for field_name in ("message_id", "node_id", "identity_fingerprint", "message_type"):
            if not getattr(message, field_name).strip():
                raise ValueError(f"{field_name} must not be empty")
        if message.sequence < 0:
            raise ValueError("sequence must not be negative")
        if not isinstance(message.payload, Mapping):
            raise ValueError("payload must be a mapping")
