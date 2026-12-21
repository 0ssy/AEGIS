"""Authenticated node-agent transport abstractions for local/self-hosted AEGIS.

The implementation uses HMAC-SHA256 with deployment-provided credentials. It
provides authenticated envelopes and replay/expiry controls without opening
network sockets or granting remote execution authority.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import secrets
import sqlite3
from threading import RLock
from typing import Mapping, Optional, Protocol

from .agent_protocol import NodeAgentMessage, NodeAgentTransportBoundary, AcceptedAgentMessage


@dataclass(frozen=True)
class AgentCredential:
    node_id: str
    key_id: str
    secret: bytes = field(repr=False)
    expires_at: Optional[str] = None
    revoked: bool = False


class CredentialProvider(Protocol):
    def get(self, node_id: str, key_id: str) -> AgentCredential:
        ...


class InMemoryCredentialProvider:
    """Safe development provider; production deployments must replace it."""

    def __init__(self) -> None:
        self._credentials: dict[tuple[str, str], AgentCredential] = {}
        self._lock = RLock()

    def put(self, credential: AgentCredential) -> None:
        if not credential.node_id.strip() or not credential.key_id.strip() or not credential.secret:
            raise ValueError("credential identity and secret are required")
        with self._lock:
            self._credentials[(credential.node_id, credential.key_id)] = credential

    def revoke(self, node_id: str, key_id: str) -> None:
        with self._lock:
            credential = self.get(node_id, key_id)
            self.put(AgentCredential(credential.node_id, credential.key_id, credential.secret, credential.expires_at, True))

    def get(self, node_id: str, key_id: str) -> AgentCredential:
        with self._lock:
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


class ReplayCacheFullError(RuntimeError):
    """Raised rather than evicting still-valid nonces and reopening replay."""

class ReplayGuard:
    """Thread-safe bounded nonce cache that never evicts unexpired entries."""

    def __init__(self, *, max_entries: int = 10000) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be positive")
        self.max_entries = max_entries
        self._seen: dict[tuple[str, str], Optional[datetime]] = {}
        self._message_ids: dict[tuple[str, str], Optional[datetime]] = {}
        self._last_sequence: dict[str, int] = {}
        self._lock = RLock()

    def accept(
        self,
        node_id: str,
        nonce: str,
        *,
        expires_at: Optional[datetime] = None,
        now: Optional[datetime] = None,
        message_id: Optional[str] = None,
        sequence: Optional[int] = None,
    ) -> None:
        if not node_id.strip() or not nonce.strip():
            raise ValueError("node_id and nonce are required")
        if message_id is not None and not message_id.strip():
            raise ValueError("message_id must not be empty")
        if sequence is not None and sequence < 0:
            raise ValueError("sequence must not be negative")
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or (expires_at is not None and expires_at.tzinfo is None):
            raise ValueError("replay timestamps must be timezone-aware")
        key = (node_id, nonce)
        with self._lock:
            expired = [
                item for item, expiry in self._seen.items()
                if expiry is not None and expiry <= current
            ]
            for item in expired:
                del self._seen[item]
            expired_ids = [
                item for item, expiry in self._message_ids.items()
                if expiry is not None and expiry <= current
            ]
            for item in expired_ids:
                del self._message_ids[item]
            if key in self._seen:
                raise ValueError("replayed node-agent nonce")
            if message_id is not None and (node_id, message_id) in self._message_ids:
                raise ValueError("duplicate node-agent message")
            if sequence is not None and sequence <= self._last_sequence.get(node_id, -1):
                raise ValueError("node-agent message sequence must increase")
            if len(self._seen) >= self.max_entries:
                raise ReplayCacheFullError("replay cache is full; refusing new messages")
            self._seen[key] = expires_at
            if message_id is not None:
                self._message_ids[(node_id, message_id)] = expires_at
            if sequence is not None:
                self._last_sequence[node_id] = sequence


class SQLiteReplayGuard(ReplayGuard):
    """SQLite-backed nonce guard that preserves replay history across restarts.

    A persistent guard requires an expiry for every nonce so expired entries
    can be safely pruned. Capacity exhaustion fails closed; valid entries are
    never evicted to make room for new messages.
    """

    def __init__(self, path: str, *, max_entries: int = 10000, timeout_seconds: float = 5.0) -> None:
        if not path:
            raise ValueError("a database path is required")
        if max_entries < 1:
            raise ValueError("max_entries must be positive")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.max_entries = max_entries
        self._lock = RLock()
        self._connection = sqlite3.connect(
            path,
            timeout=timeout_seconds,
            isolation_level=None,
            check_same_thread=False,
        )
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA busy_timeout = 5000")
        if path != ":memory:":
            self._connection.execute("PRAGMA journal_mode = WAL")
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS agent_nonce (
                node_id TEXT NOT NULL,
                nonce TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                PRIMARY KEY (node_id, nonce)
            )
            """
        )
        self._connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_agent_nonce_expiry ON agent_nonce(expires_at)"
        )
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS agent_message (
                node_id TEXT NOT NULL,
                message_id TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                PRIMARY KEY (node_id, message_id)
            )
            """
        )
        self._connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_agent_message_expiry ON agent_message(expires_at)"
        )
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS agent_sequence (
                node_id TEXT PRIMARY KEY,
                last_sequence INTEGER NOT NULL CHECK (last_sequence >= 0)
            )
            """
        )

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def accept(
        self,
        node_id: str,
        nonce: str,
        *,
        expires_at: Optional[datetime] = None,
        now: Optional[datetime] = None,
        message_id: Optional[str] = None,
        sequence: Optional[int] = None,
    ) -> None:
        if not node_id.strip() or not nonce.strip():
            raise ValueError("node_id and nonce are required")
        if message_id is not None and not message_id.strip():
            raise ValueError("message_id must not be empty")
        if sequence is not None and sequence < 0:
            raise ValueError("sequence must not be negative")
        if expires_at is None:
            raise ValueError("persistent replay entries require expires_at")
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or expires_at.tzinfo is None:
            raise ValueError("replay timestamps must be timezone-aware")
        current = current.astimezone(timezone.utc)
        expiry = expires_at.astimezone(timezone.utc)
        if expiry <= current:
            raise ValueError("cannot register an expired replay nonce")

        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                self._connection.execute(
                    "DELETE FROM agent_nonce WHERE expires_at <= ?",
                    (current.isoformat(),),
                )
                self._connection.execute(
                    "DELETE FROM agent_message WHERE expires_at <= ?",
                    (current.isoformat(),),
                )
                existing = self._connection.execute(
                    "SELECT 1 FROM agent_nonce WHERE node_id = ? AND nonce = ?",
                    (node_id, nonce),
                ).fetchone()
                if existing is not None:
                    raise ValueError("replayed node-agent nonce")
                if message_id is not None:
                    duplicate_message = self._connection.execute(
                        "SELECT 1 FROM agent_message WHERE node_id = ? AND message_id = ?",
                        (node_id, message_id),
                    ).fetchone()
                    if duplicate_message is not None:
                        raise ValueError("duplicate node-agent message")
                if sequence is not None:
                    previous = self._connection.execute(
                        "SELECT last_sequence FROM agent_sequence WHERE node_id = ?",
                        (node_id,),
                    ).fetchone()
                    if previous is not None and sequence <= int(previous["last_sequence"]):
                        raise ValueError("node-agent message sequence must increase")
                count = self._connection.execute(
                    "SELECT COUNT(*) FROM agent_nonce"
                ).fetchone()[0]
                if count >= self.max_entries:
                    raise ReplayCacheFullError("replay cache is full; refusing new messages")
                self._connection.execute(
                    "INSERT INTO agent_nonce(node_id, nonce, expires_at) VALUES (?, ?, ?)",
                    (node_id, nonce, expiry.isoformat()),
                )
                if message_id is not None:
                    self._connection.execute(
                        "INSERT INTO agent_message(node_id, message_id, expires_at) VALUES (?, ?, ?)",
                        (node_id, message_id, expiry.isoformat()),
                    )
                if sequence is not None:
                    self._connection.execute(
                        """
                        INSERT INTO agent_sequence(node_id, last_sequence) VALUES (?, ?)
                        ON CONFLICT(node_id) DO UPDATE SET last_sequence = excluded.last_sequence
                        """,
                        (node_id, sequence),
                    )
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise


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
        if max_clock_skew_seconds < 0:
            raise ValueError("max_clock_skew_seconds must not be negative")
        self.max_clock_skew_seconds = max_clock_skew_seconds

    def receive(self, envelope: SignedAgentEnvelope) -> AcceptedAgentMessage:
        if not envelope.nonce.strip() or not envelope.signature.strip():
            raise ValueError("nonce and signature are required")
        credential = self.credentials.get(envelope.message.node_id, envelope.key_id)
        if credential.revoked:
            raise PermissionError("agent credential is revoked")
        if credential.expires_at and self._expired(credential.expires_at):
            raise PermissionError("agent credential is expired")
        expiry = self._parse_timestamp(envelope.expires_at)
        if expiry <= self.clock():
            raise PermissionError("node-agent envelope is expired")
        if envelope.message.sent_at:
            sent_at = self._parse_timestamp(envelope.message.sent_at)
            if sent_at > self.clock() + timedelta(seconds=self.max_clock_skew_seconds):
                raise PermissionError("node-agent message timestamp is too far in the future")
            if sent_at > expiry:
                raise ValueError("node-agent message timestamp must precede envelope expiry")
        if not self.signer.verify(envelope, credential):
            raise PermissionError("node-agent signature verification failed")
        self.replay_guard.accept(
            envelope.message.node_id,
            envelope.nonce,
            expires_at=expiry,
            now=self.clock(),
            message_id=envelope.message.message_id,
            sequence=envelope.message.sequence,
        )
        return self.boundary.accept(envelope.message)

    def _expired(self, timestamp: str) -> bool:
        return self._parse_timestamp(timestamp) <= self.clock()

    @staticmethod
    def _parse_timestamp(timestamp: str) -> datetime:
        try:
            parsed = datetime.fromisoformat(timestamp)
        except (TypeError, ValueError) as exc:
            raise ValueError("timestamps must be ISO-8601") from exc
        if parsed.tzinfo is None:
            raise ValueError("timestamps must include a timezone")
        return parsed.astimezone(timezone.utc)


def new_credential(node_id: str, key_id: str = "dev-1", *, lifetime_seconds: int = 3600, clock=lambda: datetime.now(timezone.utc)) -> AgentCredential:
    if not node_id.strip() or not key_id.strip():
        raise ValueError("node_id and key_id are required")
    if lifetime_seconds < 1:
        raise ValueError("lifetime_seconds must be positive")
    return AgentCredential(node_id, key_id, secrets.token_bytes(32), (clock() + timedelta(seconds=lifetime_seconds)).isoformat())
