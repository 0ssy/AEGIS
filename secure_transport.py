"""Authenticated node-agent transport abstractions for local/self-hosted AEGIS.

The implementation uses HMAC-SHA256 with deployment-provided credentials. It
provides authenticated envelopes and replay/expiry controls without opening
network sockets or granting remote execution authority.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import secrets
from typing import Mapping, Optional, Protocol

from .agent_protocol import NodeAgentMessage, NodeAgentTransportBoundary, AcceptedAgentMessage


@dataclass(frozen=True)
class AgentCredential:
    node_id: str
    key_id: str
    secret: bytes
    expires_at: Optional[str] = None
    revoked: bool = False


class CredentialProvider(Protocol):
    def get(self, node_id: str, key_id: str) -> AgentCredential:
        ...


class InMemoryCredentialProvider:
    """Safe development provider; production deployments must replace it."""

    def __init__(self) -> None:
        self._credentials: dict[tuple[str, str], AgentCredential] = {}

    def put(self, credential: AgentCredential) -> None:
        if not credential.node_id.strip() or not credential.key_id.strip() or not credential.secret:
            raise ValueError("credential identity and secret are required")
        self._credentials[(credential.node_id, credential.key_id)] = credential

    def revoke(self, node_id: str, key_id: str) -> None:
        credential = self.get(node_id, key_id)
        self.put(AgentCredential(credential.node_id, credential.key_id, credential.secret, credential.expires_at, True))

    def get(self, node_id: str, key_id: str) -> AgentCredential:
        try:
            return self._credentials[(node_id, key_id)]
        except KeyError as exc:
            raise PermissionError("unknown agent credential") from exc


@dataclass(frozen=True)
class SignedAgentEnvelope:
    message: NodeAgentMessage
    key_id: str
    nonce: str
    expires_at: str
    signature: str


class HmacEnvelopeSigner:
    """Canonical HMAC signer for versioned agent envelopes."""

    @staticmethod
    def _canonical(message: NodeAgentMessage, key_id: str, nonce: str, expires_at: str) -> bytes:
        body = {
            "message_id": message.message_id,
            "node_id": message.node_id,
            "identity_fingerprint": message.identity_fingerprint,
            "message_type": message.message_type,
            "payload": dict(message.payload),
            "sequence": message.sequence,
            "contract_version": message.contract_version,
            "sent_at": message.sent_at,
            "key_id": key_id,
            "nonce": nonce,
            "expires_at": expires_at,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def sign(self, message: NodeAgentMessage, credential: AgentCredential, *, nonce: str, expires_at: str) -> SignedAgentEnvelope:
        digest = hmac.new(credential.secret, self._canonical(message, credential.key_id, nonce, expires_at), hashlib.sha256).hexdigest()
        return SignedAgentEnvelope(message, credential.key_id, nonce, expires_at, digest)

    def verify(self, envelope: SignedAgentEnvelope, credential: AgentCredential) -> bool:
        expected = hmac.new(
            credential.secret,
            self._canonical(envelope.message, envelope.key_id, envelope.nonce, envelope.expires_at),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(expected, envelope.signature)


class ReplayGuard:
    """Bounded nonce cache used to reject replayed envelopes."""

    def __init__(self, *, max_entries: int = 10000) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be positive")
        self.max_entries = max_entries
        self._seen: set[tuple[str, str]] = set()

    def accept(self, node_id: str, nonce: str) -> None:
        key = (node_id, nonce)
        if key in self._seen:
            raise ValueError("replayed node-agent nonce")
        if len(self._seen) >= self.max_entries:
            self._seen.pop()
        self._seen.add(key)


class NodeAgentTransport(Protocol):
    def receive(self, envelope: SignedAgentEnvelope) -> AcceptedAgentMessage:
        ...


class SecureNodeAgentTransport:
    """Validate signed envelopes before delegating to the existing trust boundary."""

    def __init__(
        self,
        boundary: NodeAgentTransportBoundary,
        credentials: CredentialProvider,
        *,
        signer: Optional[HmacEnvelopeSigner] = None,
        replay_guard: Optional[ReplayGuard] = None,
        clock=lambda: datetime.now(timezone.utc),
        max_clock_skew_seconds: int = 30,
    ) -> None:
        self.boundary = boundary
        self.credentials = credentials
        self.signer = signer or HmacEnvelopeSigner()
        self.replay_guard = replay_guard or ReplayGuard()
        self.clock = clock
        self.max_clock_skew_seconds = max_clock_skew_seconds

    def receive(self, envelope: SignedAgentEnvelope) -> AcceptedAgentMessage:
        if not envelope.nonce.strip() or not envelope.signature.strip():
            raise ValueError("nonce and signature are required")
        credential = self.credentials.get(envelope.message.node_id, envelope.key_id)
        if credential.revoked:
            raise PermissionError("agent credential is revoked")
        if credential.expires_at and self._expired(credential.expires_at):
            raise PermissionError("agent credential is expired")
        if self._expired(envelope.expires_at):
            raise PermissionError("node-agent envelope is expired")
        if not self.signer.verify(envelope, credential):
            raise PermissionError("node-agent signature verification failed")
        self.replay_guard.accept(envelope.message.node_id, envelope.nonce)
        return self.boundary.accept(envelope.message)

    def _expired(self, timestamp: str) -> bool:
        try:
            expiry = datetime.fromisoformat(timestamp)
        except ValueError as exc:
            raise ValueError("timestamps must be ISO-8601") from exc
        now = self.clock()
        return expiry < now - timedelta(seconds=self.max_clock_skew_seconds)


def new_credential(node_id: str, key_id: str = "dev-1", *, lifetime_seconds: int = 3600, clock=lambda: datetime.now(timezone.utc)) -> AgentCredential:
    if lifetime_seconds < 1:
        raise ValueError("lifetime_seconds must be positive")
    return AgentCredential(node_id, key_id, secrets.token_bytes(32), (clock() + timedelta(seconds=lifetime_seconds)).isoformat())
