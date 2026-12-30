"""Mutually authenticated HTTPS delivery for signed AEGIS node commands."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import socket
import ssl
import sqlite3
import tempfile
import threading
import uuid
from typing import Any, Callable, Mapping, Optional
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from urllib.parse import parse_qs, unquote, urlsplit
from pathlib import Path

from .agent_commands import (
    AcknowledgementStatus, AgentCommand, AgentCommandAcknowledgement,
    AgentCommandInbox, AgentOperation, CommandAcceptance,
)
from .contracts import Ownership, ResourceRef
from .state import ActualState, ResourceState
from .artifact_transfer import ArtifactTransferEnvelope, ArtifactTransferError
from .backup_crypto import BackupEncryptionError, encrypted_backup_key_id
from .backup_transfer import (
    BackupExportRequest, BackupImportRequest, BackupExportSigner, BackupTransferError,
)
from .storage import StorageError, VolumeConflictError
from .secure_transport import AgentCredential, CredentialProvider, ReplayGuard

class ReloadableTLSHTTPServer(ThreadingHTTPServer):
    """Wrap each accepted socket with the current TLS context.

    Unlike wrapping the listening socket itself, this permits replacing the
    context for future connections while existing TLS sessions remain intact.
    """

    def __init__(self, server_address, request_handler, *, tls_context):
        self.tls_context = tls_context
        super().__init__(server_address, request_handler)

    def get_request(self):
        request, client_address = super().get_request()
        context = self.tls_context
        try:
            request = context.wrap_socket(
                request, server_side=True, do_handshake_on_connect=False
            )
        except Exception:
            request.close()
            raise
        return request, client_address


def _reload_mtls_server_crl(
    server, *, server_cert: str, server_key: str, client_ca: str,
    client_crl: str, server_key_password: str | bytes | None = None,
):
    """Replace the listening SSLSocket context for future client handshakes."""
    if not isinstance(client_crl, str) or not client_crl.strip() or not Path(client_crl).is_file():
        raise ValueError("client_crl must be an existing CRL file")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(server_cert, server_key, password=server_key_password)
    context.load_verify_locations(cafile=client_ca)
    context.load_verify_locations(cafile=client_crl)
    context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    server.tls_context = context
    return context





class RemoteDeliveryError(RuntimeError):
    pass


class SQLiteControllerFenceStore:
    """Persist the highest authenticated controller epoch and its lease expiry."""

    def __init__(self, path: str, *, timeout_seconds: float = 5.0):
        if not path or timeout_seconds <= 0:
            raise ValueError("path and positive timeout are required")
        self.connection = sqlite3.connect(
            path, timeout=timeout_seconds, isolation_level=None,
            check_same_thread=False,
        )
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA busy_timeout=5000")
        if path != ":memory:":
            self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute(
            """
            CREATE TABLE IF NOT EXISTS controller_fence (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                controller_id TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                lease_until TEXT NOT NULL
            )
            """
        )
        self._lock = threading.RLock()

    def close(self):
        with self._lock:
            self.connection.close()

    def accept(
        self, controller_id: str, epoch: int, lease_until: str,
        *, now: Optional[datetime] = None,
    ) -> None:
        current = self._now(now)
        until = self._parse(lease_until)
        if (
            not isinstance(controller_id, str) or not controller_id.strip()
            or not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 1
        ):
            raise ValueError("controller identity and positive epoch are required")
        if until <= current:
            raise PermissionError("controller lease has expired")
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                row = self.connection.execute(
                    "SELECT * FROM controller_fence WHERE singleton=1"
                ).fetchone()
                if row is not None:
                    previous_epoch = int(row["epoch"])
                    if epoch < previous_epoch:
                        raise PermissionError("stale controller epoch")
                    if epoch == previous_epoch and controller_id != row["controller_id"]:
                        raise PermissionError("controller identity changed without an epoch increment")
                    if (
                        epoch == previous_epoch
                        and until < self._parse(row["lease_until"])
                    ):
                        raise PermissionError("controller lease renewal regressed")
                self.connection.execute(
                    """
                    INSERT INTO controller_fence(singleton,controller_id,epoch,lease_until)
                    VALUES(1,?,?,?)
                    ON CONFLICT(singleton) DO UPDATE SET
                        controller_id=excluded.controller_id,
                        epoch=excluded.epoch,
                        lease_until=excluded.lease_until
                    """,
                    (controller_id, epoch, until.isoformat()),
                )
                self.connection.execute("COMMIT")
            except Exception:
                self.connection.execute("ROLLBACK")
                raise

    def last_accepted(self) -> Optional[tuple[str, int, str]]:
        """Return the last persisted controller fence, even when its lease expired.

        This is diagnostic/recovery state only. Call current() before authorizing
        command execution; an expired lease must never be treated as live.
        """
        with self._lock:
            row = self.connection.execute(
                "SELECT controller_id, epoch, lease_until "
                "FROM controller_fence WHERE singleton=1"
            ).fetchone()
            if row is None:
                return None
            return row["controller_id"], int(row["epoch"]), row["lease_until"]

    def current(self, *, now: Optional[datetime] = None) -> tuple[str, int]:
        current = self._now(now)
        with self._lock:
            row = self.connection.execute(
                "SELECT * FROM controller_fence WHERE singleton=1"
            ).fetchone()
            if row is None or self._parse(row["lease_until"]) <= current:
                raise PermissionError("no live authenticated controller lease")
            return row["controller_id"], int(row["epoch"])

    @staticmethod
    def _now(value: Optional[datetime]) -> datetime:
        current = value or datetime.now(timezone.utc)
        if current.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return current.astimezone(timezone.utc)

    @staticmethod
    def _parse(value: str) -> datetime:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            raise ValueError("timestamp must include timezone")
        return parsed.astimezone(timezone.utc)


class SQLiteSequenceStore:
    """Persistent per-target-node monotonic sequence numbers for command envelopes."""

    def __init__(self, path: str):
        if not path:
            raise ValueError("path is required")
        self.connection = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA busy_timeout=5000")
        if path != ":memory:":
            self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute(
            "CREATE TABLE IF NOT EXISTS command_sequence(node_id TEXT PRIMARY KEY, sequence INTEGER NOT NULL)"
        )
        self._lock = threading.RLock()
        # Sequence numbers are assigned before HTTP requests. Sharing this
        # lock within one replay-protected transport lane prevents a later
        # number from arriving first and making an earlier request look replayed.
        self.send_lock = threading.RLock()

    def close(self):
        with self._lock:
            self.connection.close()

    def next(self, node_id: str) -> int:
        if not node_id.strip():
            raise ValueError("node_id is required")
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                row = self.connection.execute(
                    "SELECT sequence FROM command_sequence WHERE node_id=?", (node_id,)
                ).fetchone()
                value = int(row["sequence"]) + 1 if row else 1
                self.connection.execute(
                    """
                    INSERT INTO command_sequence(node_id,sequence) VALUES(?,?)
                    ON CONFLICT(node_id) DO UPDATE SET sequence=excluded.sequence
                    """,
                    (node_id, value),
                )
                self.connection.execute("COMMIT")
                return value
            except Exception:
                self.connection.execute("ROLLBACK")
                raise

    def current(self, node_id: str) -> int:
        if not node_id.strip():
            raise ValueError("node_id is required")
        with self._lock:
            row = self.connection.execute(
                "SELECT sequence FROM command_sequence WHERE node_id=?", (node_id,)
            ).fetchone()
            return int(row["sequence"]) if row else 0

    def ensure_at_least(self, node_id: str, sequence: int) -> None:
        if not node_id.strip():
            raise ValueError("node_id is required")
        if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 0:
            raise ValueError("sequence must be a non-negative integer")
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                self.connection.execute(
                    """
                    INSERT INTO command_sequence(node_id,sequence) VALUES(?,?)
                    ON CONFLICT(node_id) DO UPDATE SET
                        sequence=MAX(command_sequence.sequence, excluded.sequence)
                    """,
                    (node_id, sequence),
                )
                self.connection.execute("COMMIT")
            except Exception:
                self.connection.execute("ROLLBACK")
                raise


def _serialize_sequence_send(method):
    """Keep one sequence store's numbered network requests in arrival order."""
    def wrapped(self, *args, **kwargs):
        with self.sequence_store.send_lock:
            return method(self, *args, **kwargs)
    wrapped.__name__ = method.__name__
    wrapped.__doc__ = method.__doc__
    return wrapped


@dataclass(frozen=True)
class SignedCommandEnvelope:
    command: AgentCommand
    key_id: str
    nonce: str
    message_id: str
    sequence: int
    controller_lease_until: str
    signature: str


class CommandEnvelopeSigner:
    """Canonical HMAC-SHA256 signer for controller-to-node commands."""

    @staticmethod
    def _body(
        command: AgentCommand, key_id: str, nonce: str, message_id: str,
        sequence: int, controller_lease_until: str,
    ) -> bytes:
        body = {
            "command": {
                "target_node_id": command.target_node_id,
                "workload_id": command.workload_id,
                "workload_generation": command.workload_generation,
                "operation": command.operation.value,
                "controller_id": command.controller_id,
                "controller_epoch": command.controller_epoch,
                "idempotency_key": command.idempotency_key,
                "correlation_id": command.correlation_id,
                "issued_at": command.issued_at,
                "deadline": command.deadline,
                "payload": dict(command.payload),
                "command_id": command.command_id,
                "schema_version": command.schema_version,
            },
            "key_id": key_id,
            "nonce": nonce,
            "message_id": message_id,
            "sequence": sequence,
            "controller_lease_until": controller_lease_until,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()

    def sign(
        self, command: AgentCommand, credential: AgentCredential, *,
        nonce: str, message_id: str, sequence: int, controller_lease_until: str,
    ) -> SignedCommandEnvelope:
        if credential.node_id != command.controller_id:
            raise PermissionError("credential does not belong to the command controller")
        if not nonce.strip() or not message_id.strip():
            raise ValueError("nonce and message_id are required")
        if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
            raise ValueError("sequence must be a positive integer")
        digest = hmac.new(
            credential.secret,
            self._body(command, credential.key_id, nonce, message_id, sequence, controller_lease_until),
            hashlib.sha256,
        ).hexdigest()
        return SignedCommandEnvelope(
            command, credential.key_id, nonce, message_id, sequence,
            controller_lease_until, digest,
        )

    def verify(self, envelope: SignedCommandEnvelope, credential: AgentCredential) -> bool:
        expected = hmac.new(
            credential.secret,
            self._body(
                envelope.command, envelope.key_id, envelope.nonce, envelope.message_id,
                envelope.sequence, envelope.controller_lease_until,
            ),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(expected, envelope.signature)


class NodeCommandReceiver:
    """Verify controller identity, replay, lease epoch, then durably accept a command."""

    def __init__(
        self,
        *,
        node_id: str,
        inbox: AgentCommandInbox,
        credentials: CredentialProvider,
        fence_store: SQLiteControllerFenceStore,
        replay_guard: ReplayGuard,
        signer: Optional[CommandEnvelopeSigner] = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        max_clock_skew_seconds: int = 30,
    ):
        if inbox.local_node_id != node_id:
            raise ValueError("receiver and inbox node identities must match")
        if max_clock_skew_seconds < 0:
            raise ValueError("max_clock_skew_seconds must not be negative")
        self.node_id, self.inbox = node_id, inbox
        self.credentials, self.fence_store, self.replay_guard = credentials, fence_store, replay_guard
        self.signer = signer or CommandEnvelopeSigner()
        self.clock, self.max_clock_skew_seconds = clock, max_clock_skew_seconds

    def receive(self, envelope: SignedCommandEnvelope) -> CommandAcceptance:
        command = envelope.command
        now = self._now()
        if command.target_node_id != self.node_id:
            raise PermissionError("command targets a different node")
        if (
            not isinstance(command.controller_epoch, int)
            or isinstance(command.controller_epoch, bool)
            or command.controller_epoch < 1
            or not isinstance(command.workload_generation, int)
            or isinstance(command.workload_generation, bool)
            or command.workload_generation < 1
        ):
            raise ValueError("command generations must be positive integers")
        if (
            not envelope.nonce.strip() or not envelope.message_id.strip()
            or not isinstance(envelope.sequence, int)
            or isinstance(envelope.sequence, bool) or envelope.sequence < 1
        ):
            raise ValueError("nonce, message_id, and positive sequence are required")
        credential = self.credentials.get(command.controller_id, envelope.key_id)
        if credential.node_id != command.controller_id:
            raise PermissionError("credential identity does not match the command controller")
        if credential.revoked:
            raise PermissionError("controller credential is revoked")
        if credential.expires_at and self._parse(credential.expires_at) <= now:
            raise PermissionError("controller credential is expired")
        lease_until = self._parse(envelope.controller_lease_until)
        deadline = self._parse(command.deadline)
        issued = self._parse(command.issued_at)
        if lease_until <= now:
            raise PermissionError("controller lease has expired")
        if deadline <= now:
            raise PermissionError("command has expired")
        if issued > now + timedelta(seconds=self.max_clock_skew_seconds):
            raise PermissionError("command issue time is too far in the future")
        if deadline <= issued:
            raise ValueError("command deadline must follow issue time")
        if not self.signer.verify(envelope, credential):
            raise PermissionError("controller command signature verification failed")
        self.replay_guard.accept(
            command.controller_id,
            envelope.nonce,
            expires_at=min(deadline, lease_until),
            now=now,
            message_id=envelope.message_id,
            sequence=envelope.sequence,
        )
        self.fence_store.accept(
            command.controller_id, command.controller_epoch,
            envelope.controller_lease_until, now=now,
        )
        return self.inbox.accept(
            command,
            current_controller_id=command.controller_id,
            current_controller_epoch=command.controller_epoch,
            now=now,
        )

    def _now(self) -> datetime:
        current = self.clock()
        if current.tzinfo is None:
            raise ValueError("receiver clock must be timezone-aware")
        return current.astimezone(timezone.utc)

    @staticmethod
    def _parse(value: str) -> datetime:
        try:
            parsed = datetime.fromisoformat(value)
        except (TypeError, ValueError) as exc:
            raise ValueError("timestamps must be ISO-8601") from exc
        if parsed.tzinfo is None:
            raise ValueError("timestamps must include a timezone")
        return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class SignedAcknowledgementEnvelope:
    acknowledgement: AgentCommandAcknowledgement
    key_id: str
    nonce: str
    message_id: str
    sequence: int
    signature: str


@dataclass(frozen=True)
class AcknowledgementReceipt:
    command_id: str
    accepted: bool
    duplicate: bool


class AcknowledgementEnvelopeSigner:
    @staticmethod
    def _body(ack: AgentCommandAcknowledgement, key_id: str, nonce: str,
              message_id: str, sequence: int) -> bytes:
        body = {
            "acknowledgement": {
                "command_id": ack.command_id,
                "node_id": ack.node_id,
                "workload_id": ack.workload_id,
                "workload_generation": ack.workload_generation,
                "controller_epoch": ack.controller_epoch,
                "status": ack.status.value,
                "acknowledged_at": ack.acknowledged_at,
                "correlation_id": ack.correlation_id,
                "detail": ack.detail,
                "schema_version": ack.schema_version,
            },
            "key_id": key_id, "nonce": nonce,
            "message_id": message_id, "sequence": sequence,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()

    def sign(self, ack: AgentCommandAcknowledgement, credential: AgentCredential,
             *, nonce: str, message_id: str, sequence: int) -> SignedAcknowledgementEnvelope:
        if credential.node_id != ack.node_id:
            raise PermissionError("credential does not belong to acknowledgement node")
        if not nonce.strip() or not message_id.strip():
            raise ValueError("nonce and message_id are required")
        if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
            raise ValueError("sequence must be a positive integer")
        signature = hmac.new(
            credential.secret,
            self._body(ack, credential.key_id, nonce, message_id, sequence),
            hashlib.sha256,
        ).hexdigest()
        return SignedAcknowledgementEnvelope(
            ack, credential.key_id, nonce, message_id, sequence, signature
        )

    def verify(self, envelope: SignedAcknowledgementEnvelope,
               credential: AgentCredential) -> bool:
        expected = hmac.new(
            credential.secret,
            self._body(
                envelope.acknowledgement, envelope.key_id, envelope.nonce,
                envelope.message_id, envelope.sequence,
            ),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(expected, envelope.signature)


class NodeAcknowledgementReceiver:
    """Authenticate and persist node execution evidence at the control plane."""

    def __init__(
        self, *, repository, credentials: CredentialProvider,
        replay_guard: ReplayGuard, signer: Optional[AcknowledgementEnvelopeSigner] = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        max_clock_skew_seconds: int = 30, max_age_seconds: int = 7 * 24 * 3600,
    ):
        self.repository, self.credentials, self.replay_guard = repository, credentials, replay_guard
        if max_clock_skew_seconds < 0 or max_age_seconds < 1:
            raise ValueError("invalid acknowledgement time limits")
        self.signer = signer or AcknowledgementEnvelopeSigner()
        self.clock, self.max_clock_skew_seconds = clock, max_clock_skew_seconds
        self.max_age_seconds = max_age_seconds

    def receive(self, envelope: SignedAcknowledgementEnvelope) -> AcknowledgementReceipt:
        ack = envelope.acknowledgement
        now = self.clock()
        if now.tzinfo is None:
            raise ValueError("receiver clock must be timezone-aware")
        now = now.astimezone(timezone.utc)
        if (
            not envelope.nonce.strip() or not envelope.message_id.strip()
            or not isinstance(envelope.sequence, int) or isinstance(envelope.sequence, bool)
            or envelope.sequence < 1
        ):
            raise ValueError("nonce, message_id, and positive sequence are required")
        if (
            not isinstance(ack.status, AcknowledgementStatus)
            or ack.status == AcknowledgementStatus.ACCEPTED
        ):
            raise ValueError("only terminal execution acknowledgements are accepted")
        credential = self.credentials.get(ack.node_id, envelope.key_id)
        if credential.node_id != ack.node_id:
            raise PermissionError("credential identity does not match acknowledgement node")
        if credential.revoked:
            raise PermissionError("node credential is revoked")
        if credential.expires_at:
            credential_expiry = datetime.fromisoformat(credential.expires_at)
            if credential_expiry.tzinfo is None:
                raise ValueError("node credential expiry must include timezone")
            if credential_expiry.astimezone(timezone.utc) <= now:
                raise PermissionError("node credential is expired")
        acknowledged_at = datetime.fromisoformat(ack.acknowledged_at)
        if acknowledged_at.tzinfo is None:
            raise ValueError("acknowledgement timestamp must include timezone")
        acknowledged_at = acknowledged_at.astimezone(timezone.utc)
        if acknowledged_at > now + timedelta(seconds=self.max_clock_skew_seconds):
            raise PermissionError("acknowledgement timestamp is too far in the future")
        if acknowledged_at < now - timedelta(seconds=self.max_age_seconds):
            raise PermissionError("acknowledgement is too old")
        if not self.signer.verify(envelope, credential):
            raise PermissionError("node acknowledgement signature verification failed")
        self.replay_guard.accept(
            ack.node_id, envelope.nonce,
            expires_at=now + timedelta(seconds=self.max_age_seconds),
            now=now, message_id=envelope.message_id, sequence=envelope.sequence,
        )
        inserted = self.repository.record_agent_acknowledgement(ack, now=now)
        return AcknowledgementReceipt(ack.command_id, True, not inserted)


class NodeAcknowledgementHTTPClient:
    """mTLS client that sends signed terminal acknowledgements to the control plane."""

    def __init__(
        self, base_url: str, *, server_ca: str, client_cert: str, client_key: str,
        credential: AgentCredential, sequence_store: SQLiteSequenceStore,
        client_key_password: str | bytes | None = None,
        timeout_seconds: float = 10.0,
        signer: Optional[AcknowledgementEnvelopeSigner] = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ):
        if not base_url.startswith("https://"):
            raise ValueError("acknowledgement transport requires HTTPS")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.url = base_url.rstrip("/") + "/v1/acknowledgements"
        self.credential, self.sequence_store = credential, sequence_store
        self.server_ca = server_ca
        self.timeout_seconds, self.signer, self.clock = timeout_seconds, signer or AcknowledgementEnvelopeSigner(), clock
        self.context = ssl.create_default_context(cafile=server_ca)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(client_cert, client_key, password=client_key_password)

    def reload_identity(
        self, certificate_path: str, private_key_path: str, *,
        private_key_password: str | bytes | None = None,
    ) -> None:
        """Reload the mTLS client identity for subsequent acknowledgement requests."""
        if not isinstance(certificate_path, str) or not certificate_path.strip():
            raise ValueError("certificate_path is required")
        if not isinstance(private_key_path, str) or not private_key_path.strip():
            raise ValueError("private_key_path is required")
        context = ssl.create_default_context(cafile=self.server_ca)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(
            certificate_path, private_key_path, password=private_key_password
        )
        self.context = context

    @_serialize_sequence_send
    def send(self, ack: AgentCommandAcknowledgement) -> AcknowledgementReceipt:
        envelope = self.signer.sign(
            ack, self.credential, nonce=secrets.token_urlsafe(24),
            message_id=str(uuid.uuid4()),
            sequence=self.sequence_store.next(ack.node_id),
        )
        body = {
            "acknowledgement": {
                "command_id": ack.command_id, "node_id": ack.node_id,
                "workload_id": ack.workload_id,
                "workload_generation": ack.workload_generation,
                "controller_epoch": ack.controller_epoch,
                "status": ack.status.value, "acknowledged_at": ack.acknowledged_at,
                "correlation_id": ack.correlation_id, "detail": ack.detail,
                "schema_version": ack.schema_version,
            },
            "key_id": envelope.key_id, "nonce": envelope.nonce,
            "message_id": envelope.message_id, "sequence": envelope.sequence,
            "signature": envelope.signature,
        }
        request = Request(
            self.url, data=json.dumps(body, sort_keys=True).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        try:
            with urlopen(request, context=self.context, timeout=self.timeout_seconds) as response:
                result = json.loads(response.read())
                if not result.get("accepted"):
                    raise RemoteDeliveryError("control plane did not accept acknowledgement")
                return AcknowledgementReceipt(
                    result["command_id"], True, bool(result.get("duplicate"))
                )
        except HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:1000]
            raise RemoteDeliveryError(f"control plane returned HTTP {exc.code}: {detail}") from exc
        except (URLError, TimeoutError, socket.timeout, ssl.SSLError) as exc:
            raise RemoteDeliveryError(f"acknowledgement delivery failed: {exc}") from exc


class ControlPlaneAcknowledgementHTTPServer:
    """mTLS endpoint for terminal node execution acknowledgements."""

    def __init__(
        self, receiver: NodeAcknowledgementReceiver, *, host: str, port: int,
        server_cert: str, server_key: str, client_ca: str,
        max_body_bytes: int = 1024 * 1024,
        peer_identity_verifier: Optional[Callable[[bytes, str, str], bool]] = None,
        client_crl: Optional[str] = None,
    ):
        if max_body_bytes < 1:
            raise ValueError("max_body_bytes must be positive")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_cert_chain(server_cert, server_key)
        self._tls_context = context
        self._server_cert = server_cert
        self._server_key = server_key
        self._client_ca = client_ca
        self._client_crl = client_crl
        context.load_verify_locations(cafile=client_ca)
        if client_crl:
            context.load_verify_locations(cafile=client_crl)
            context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
        self.peer_identity_verifier = peer_identity_verifier
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def setup(self):
                super().setup()
                self.connection.settimeout(5.0)

            def do_POST(self):
                if self.path != "/v1/acknowledgements":
                    self.send_error(404)
                    return
                if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
                    self.send_error(415)
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self.send_error(400)
                    return
                if length < 1 or length > outer.max_body_bytes:
                    self.send_error(413 if length > outer.max_body_bytes else 400)
                    return
                try:
                    body = json.loads(self.rfile.read(length))
                    envelope = outer._envelope_from_body(body)
                    outer._verify_peer_identity(
                        self, "node", envelope.acknowledgement.node_id
                    )
                    receipt = outer.receiver.receive(envelope)
                    self._json(200, {
                        "command_id": receipt.command_id,
                        "accepted": receipt.accepted,
                        "duplicate": receipt.duplicate,
                    })
                except PermissionError as exc:
                    self._json(403, {"error": str(exc)[:1000]})
                except (ValueError, KeyError, TypeError) as exc:
                    self._json(400, {"error": str(exc)[:1000]})
                except Exception:
                    self._json(500, {"error": "internal acknowledgement receiver error"})

            def _json(self, status: int, value: Mapping[str, Any]):
                encoded = json.dumps(value, sort_keys=True).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, format, *args):
                return

        self.max_body_bytes = max_body_bytes
        self.receiver = receiver
        self.server = ReloadableTLSHTTPServer((host, port), Handler, tls_context=context)
        # server_close waits for in-flight receivers so restart cannot leave an
        # old handler racing the replacement server's durable replay state.
        self.server.daemon_threads = False
        

    @property
    def address(self):
        return self.server.server_address

    def serve_forever(self):
        self.server.serve_forever()

    def shutdown(self):
        self.server.shutdown()
        self.server.server_close()

    def reload_client_crl(self, client_crl: str) -> None:
        """Atomically replace the client CA/CRL trust context for new handshakes."""
        context = _reload_mtls_server_crl(
            self.server,
            server_cert=self._server_cert,
            server_key=self._server_key,
            client_ca=self._client_ca,
            client_crl=client_crl,
        )
        self._tls_context = context
        self._client_crl = client_crl


    def _verify_peer_identity(
        self, handler: BaseHTTPRequestHandler, kind: str, identity_id: str,
    ) -> None:
        verifier = getattr(self, "peer_identity_verifier", None)
        if verifier is None:
            return
        certificate_der = handler.connection.getpeercert(binary_form=True)
        if not certificate_der or not verifier(
            certificate_der, kind, identity_id,
        ):
            raise PermissionError("mTLS peer certificate identity does not match signed identity")

    @staticmethod
    def _envelope_from_body(body: Mapping[str, Any]) -> SignedAcknowledgementEnvelope:
        data = body["acknowledgement"]
        for field in ("workload_generation", "controller_epoch"):
            value = data[field]
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValueError(f"{field} must be an integer")
        sequence = body["sequence"]
        if not isinstance(sequence, int) or isinstance(sequence, bool):
            raise ValueError("sequence must be an integer")
        ack = AgentCommandAcknowledgement(
            command_id=data["command_id"], node_id=data["node_id"],
            workload_id=data["workload_id"],
            workload_generation=int(data["workload_generation"]),
            controller_epoch=int(data["controller_epoch"]),
            status=AcknowledgementStatus(data["status"]),
            acknowledged_at=data["acknowledged_at"],
            correlation_id=data["correlation_id"], detail=data.get("detail"),
            schema_version=data["schema_version"],
        )
        return SignedAcknowledgementEnvelope(
            ack, body["key_id"], body["nonce"], body["message_id"],
            sequence, body["signature"],
        )


@dataclass(frozen=True)
class NodeHeartbeat:
    node_id: str
    sent_at: str
    capabilities: tuple[str, ...] = ()
    health: Mapping[str, Any] = field(default_factory=dict)
    actual_states: tuple[ActualState, ...] = ()


@dataclass(frozen=True)
class SignedHeartbeatEnvelope:
    heartbeat: NodeHeartbeat
    key_id: str
    nonce: str
    message_id: str
    sequence: int
    signature: str


@dataclass(frozen=True)
class HeartbeatReceipt:
    node_id: str
    sequence: int
    accepted: bool
    duplicate: bool
    controller_id: Optional[str] = None
    controller_epoch: Optional[int] = None
    controller_lease_until: Optional[str] = None


def _validate_resource_usage(value: Any) -> None:
    if not isinstance(value, Mapping):
        raise ValueError("resource_usage must be an object")
    allowed = {
        "cpu_count", "cpu_load_1m", "memory_total_mb",
        "memory_available_mb", "disk_total_gb", "disk_available_gb",
        "observed_at", "workloads",
    }
    if set(value) - allowed:
        raise ValueError("resource_usage contains unsupported fields")
    cpu_count = value.get("cpu_count")
    if not isinstance(cpu_count, int) or isinstance(cpu_count, bool) or cpu_count < 1:
        raise ValueError("resource_usage cpu_count must be a positive integer")
    cpu_load = value.get("cpu_load_1m")
    if cpu_load is not None and (
        isinstance(cpu_load, bool) or not isinstance(cpu_load, (int, float))
        or not math.isfinite(cpu_load) or cpu_load < 0
    ):
        raise ValueError("resource_usage cpu_load_1m must be a finite non-negative number")
    for key in ("memory_total_mb", "memory_available_mb"):
        item = value.get(key)
        if item is not None and (
            not isinstance(item, int) or isinstance(item, bool) or item < 0
        ):
            raise ValueError(f"resource_usage {key} must be a non-negative integer")
    for key in ("disk_total_gb", "disk_available_gb"):
        item = value.get(key)
        if item is not None and (
            isinstance(item, bool) or not isinstance(item, (int, float))
            or not math.isfinite(item) or item < 0
        ):
            raise ValueError(f"resource_usage {key} must be a finite non-negative number")
    total_memory = value.get("memory_total_mb")
    available_memory = value.get("memory_available_mb")
    if total_memory is not None and available_memory is not None and available_memory > total_memory:
        raise ValueError("resource_usage available memory exceeds total memory")
    total_disk = value.get("disk_total_gb")
    available_disk = value.get("disk_available_gb")
    if total_disk is not None and available_disk is not None and available_disk > total_disk:
        raise ValueError("resource_usage available disk exceeds total disk")
    observed_at = value.get("observed_at")
    if not isinstance(observed_at, str) or not observed_at.strip():
        raise ValueError("resource_usage observed_at is required")
    timestamp = datetime.fromisoformat(observed_at)
    if timestamp.tzinfo is None:
        raise ValueError("resource_usage observed_at must include timezone")
    workloads = value.get("workloads")
    if workloads is not None:
        if not isinstance(workloads, list) or len(workloads) > 1024:
            raise ValueError("resource_usage workloads must be a bounded list or null")
        for item in workloads:
            if not isinstance(item, Mapping):
                raise ValueError("each workload resource sample must be an object")
            required = {
                "container_id", "node_id", "scope", "workload_id", "generation",
                "cpu_percent", "memory_used_bytes", "memory_limit_bytes", "pids",
                "block_read_bytes", "block_write_bytes",
            }
            if set(item) != required:
                raise ValueError("workload resource sample has unsupported fields")
            limits = {"container_id": 128, "node_id": 256, "workload_id": 256}
            for key, maximum in limits.items():
                if (
                    not isinstance(item.get(key), str) or not item[key].strip()
                    or len(item[key]) > maximum
                ):
                    raise ValueError(f"workload resource {key} must be a bounded non-empty string")
            scope = item.get("scope")
            if scope is not None and (
                not isinstance(scope, str) or not scope.strip() or len(scope) > 256
            ):
                raise ValueError("workload resource scope must be a bounded non-empty string or null")
            generation = item.get("generation")
            if not isinstance(generation, int) or isinstance(generation, bool) or generation < 1:
                raise ValueError("workload resource generation must be a positive integer")
            cpu_percent = item.get("cpu_percent")
            if (
                isinstance(cpu_percent, bool) or not isinstance(cpu_percent, (int, float))
                or not math.isfinite(cpu_percent) or cpu_percent < 0
            ):
                raise ValueError("workload cpu_percent must be finite and non-negative")
            for key in (
                "memory_used_bytes", "memory_limit_bytes", "pids",
                "block_read_bytes", "block_write_bytes",
            ):
                number = item.get(key)
                if not isinstance(number, int) or isinstance(number, bool) or number < 0:
                    raise ValueError(f"workload resource {key} must be a non-negative integer")
            if item["memory_limit_bytes"] and item["memory_used_bytes"] > item["memory_limit_bytes"]:
                raise ValueError("workload memory usage exceeds its configured limit")


class HeartbeatEnvelopeSigner:
    @staticmethod
    def _state_body(state: ActualState) -> dict[str, Any]:
        return {
            "scope": state.scope,
            "contract_version": state.contract_version,
            "observed_at": state.observed_at,
            "resources": [
                {
                    "resource": {
                        "resource_id": item.resource.resource_id,
                        "resource_type": item.resource.resource_type,
                        "provider": item.resource.provider,
                        "ownership": item.resource.ownership.value,
                        "metadata": dict(item.resource.metadata),
                    },
                    "spec": dict(item.spec),
                }
                for item in state.resources
            ],
        }

    @classmethod
    def _body(cls, heartbeat: NodeHeartbeat, key_id: str, nonce: str,
              message_id: str, sequence: int) -> bytes:
        body = {
            "heartbeat": {
                "node_id": heartbeat.node_id,
                "sent_at": heartbeat.sent_at,
                "capabilities": list(heartbeat.capabilities),
                "health": dict(heartbeat.health or {}),
                "actual_states": [cls._state_body(item) for item in heartbeat.actual_states],
            },
            "key_id": key_id, "nonce": nonce,
            "message_id": message_id, "sequence": sequence,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()

    def sign(self, heartbeat: NodeHeartbeat, credential: AgentCredential, *,
             nonce: str, message_id: str, sequence: int) -> SignedHeartbeatEnvelope:
        if credential.node_id != heartbeat.node_id:
            raise PermissionError("credential does not belong to heartbeat node")
        if not nonce.strip() or not message_id.strip():
            raise ValueError("nonce and message_id are required")
        if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
            raise ValueError("sequence must be a positive integer")
        signature = hmac.new(
            credential.secret,
            self._body(heartbeat, credential.key_id, nonce, message_id, sequence),
            hashlib.sha256,
        ).hexdigest()
        return SignedHeartbeatEnvelope(
            heartbeat, credential.key_id, nonce, message_id, sequence, signature
        )

    def verify(self, envelope: SignedHeartbeatEnvelope, credential: AgentCredential) -> bool:
        expected = hmac.new(
            credential.secret,
            self._body(
                envelope.heartbeat, envelope.key_id, envelope.nonce,
                envelope.message_id, envelope.sequence,
            ),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(expected, envelope.signature)


class NodeHeartbeatReceiver:
    """Authenticate a node heartbeat and merge only that node's actual resources."""

    def __init__(
        self, *, repository, credentials: CredentialProvider, replay_guard: ReplayGuard,
        signer: Optional[HeartbeatEnvelopeSigner] = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        max_clock_skew_seconds: int = 30, max_age_seconds: int = 300,
    ):
        if max_clock_skew_seconds < 0 or max_age_seconds < 1:
            raise ValueError("invalid heartbeat time limits")
        self.repository, self.credentials, self.replay_guard = repository, credentials, replay_guard
        self.signer = signer or HeartbeatEnvelopeSigner()
        self.clock, self.max_clock_skew_seconds, self.max_age_seconds = clock, max_clock_skew_seconds, max_age_seconds

    def receive(self, envelope: SignedHeartbeatEnvelope) -> HeartbeatReceipt:
        heartbeat = envelope.heartbeat
        now = self.clock()
        if now.tzinfo is None:
            raise ValueError("receiver clock must be timezone-aware")
        now = now.astimezone(timezone.utc)
        if (
            not envelope.nonce.strip() or not envelope.message_id.strip()
            or not isinstance(envelope.sequence, int) or isinstance(envelope.sequence, bool)
            or envelope.sequence < 1
        ):
            raise ValueError("nonce, message_id, and positive sequence are required")
        if not isinstance(heartbeat.node_id, str) or not heartbeat.node_id.strip():
            raise ValueError("heartbeat node_id is required")
        credential = self.credentials.get(heartbeat.node_id, envelope.key_id)
        if credential.node_id != heartbeat.node_id:
            raise PermissionError("credential identity does not match heartbeat node")
        if credential.revoked:
            raise PermissionError("node credential is revoked")
        if credential.expires_at:
            expiry = datetime.fromisoformat(credential.expires_at)
            if expiry.tzinfo is None:
                raise ValueError("node credential expiry must include timezone")
            if expiry.astimezone(timezone.utc) <= now:
                raise PermissionError("node credential is expired")
        sent_at = datetime.fromisoformat(heartbeat.sent_at)
        if sent_at.tzinfo is None:
            raise ValueError("heartbeat timestamp must include timezone")
        sent_at = sent_at.astimezone(timezone.utc)
        if sent_at > now + timedelta(seconds=self.max_clock_skew_seconds):
            raise PermissionError("heartbeat timestamp is too far in the future")
        if sent_at < now - timedelta(seconds=self.max_age_seconds):
            raise PermissionError("heartbeat is too old")
        if not isinstance(heartbeat.capabilities, tuple) or any(
            not isinstance(item, str) or not item.strip() for item in heartbeat.capabilities
        ):
            raise ValueError("heartbeat capabilities must be non-empty strings")
        if not isinstance(heartbeat.health or {}, Mapping):
            raise ValueError("heartbeat health must be an object")
        resource_usage = (heartbeat.health or {}).get("resource_usage")
        if resource_usage is not None:
            _validate_resource_usage(resource_usage)
            for workload_sample in resource_usage.get("workloads") or ():
                if workload_sample["node_id"] != heartbeat.node_id:
                    raise ValueError("workload resource node_id does not match heartbeat identity")
        sli_metrics = (heartbeat.health or {}).get("sli")
        if sli_metrics is not None:
            if not isinstance(sli_metrics, Mapping) or len(sli_metrics) > 256:
                raise ValueError("heartbeat SLI metrics must be an object with at most 256 services")
            for service_id, counters in sli_metrics.items():
                if not isinstance(service_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", service_id):
                    raise ValueError("heartbeat SLI service identity is invalid")
                if not isinstance(counters, Mapping) or set(counters) != {"good_events", "total_events"}:
                    raise ValueError("heartbeat SLI counters must contain good_events and total_events")
                good, total = counters["good_events"], counters["total_events"]
                if (not isinstance(good, int) or isinstance(good, bool)
                    or not isinstance(total, int) or isinstance(total, bool)
                    or total < 1 or good < 0 or good > total):
                    raise ValueError("heartbeat SLI counters are invalid")
        if not isinstance(heartbeat.actual_states, tuple):
            raise ValueError("heartbeat actual_states must be a tuple")
        if not self.signer.verify(envelope, credential):
            raise PermissionError("heartbeat signature verification failed")
        self.replay_guard.accept(
            heartbeat.node_id, envelope.nonce,
            expires_at=now + timedelta(seconds=self.max_age_seconds),
            now=now, message_id=envelope.message_id, sequence=envelope.sequence,
        )
        grouped: dict[str, tuple[ResourceState, ...]] = {}
        for state in heartbeat.actual_states:
            if not isinstance(state, ActualState):
                raise ValueError("heartbeat actual state is malformed")
            if state.scope in grouped:
                raise ValueError("heartbeat contains duplicate actual-state scopes")
            resources = state.resources
            for item in resources:
                if item.resource.metadata.get("node_id") != heartbeat.node_id:
                    raise PermissionError("actual resource is not owned by reporting node")
                if item.resource.resource_type != "workload" or item.resource.ownership not in {
                    Ownership.AEGIS, Ownership.ADOPTED
                }:
                    raise PermissionError("node may report only AEGIS-managed or adopted workloads")
            grouped[state.scope] = resources
        inserted = self.repository.record_node_heartbeat(
            heartbeat.node_id, sequence=envelope.sequence,
            sent_at=sent_at.isoformat(), capabilities=heartbeat.capabilities,
            health=heartbeat.health or {}, now=now,
        )
        scopes = set(self.repository.list_scopes()) | set(grouped)
        for scope in sorted(scopes):
            self.repository.merge_actual_for_node(
                scope, heartbeat.node_id, grouped.get(scope, ()),
                observed_at=sent_at.isoformat(),
            )
        return HeartbeatReceipt(
            heartbeat.node_id, envelope.sequence, True, not inserted
        )


class NodeHeartbeatHTTPClient:
    """mTLS client for signed node heartbeat and actual-state observations."""

    def __init__(
        self, base_url: str, *, server_ca: str, client_cert: str, client_key: str,
        credential: AgentCredential, sequence_store: SQLiteSequenceStore,
        client_key_password: str | bytes | None = None,
        timeout_seconds: float = 10.0,
        signer: Optional[HeartbeatEnvelopeSigner] = None,
    ):
        if not base_url.startswith("https://"):
            raise ValueError("heartbeat transport requires HTTPS")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.url = base_url.rstrip("/") + "/v1/heartbeats"
        self.credential, self.sequence_store = credential, sequence_store
        self.server_ca = server_ca
        self.timeout_seconds, self.signer = timeout_seconds, signer or HeartbeatEnvelopeSigner()
        self._identity_lock = threading.RLock()
        self.client_cert = str(Path(client_cert).resolve(strict=True))
        self.client_key = str(Path(client_key).resolve(strict=True))
        self.client_key_password = client_key_password
        self.context = ssl.create_default_context(cafile=server_ca)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(
            self.client_cert, self.client_key, password=client_key_password
        )

    def reload_identity(
        self, certificate_path: str, private_key_path: str, *,
        private_key_password: str | bytes | None = None,
    ) -> None:
        """Reload the mTLS client identity for subsequent heartbeat requests."""
        if not isinstance(certificate_path, str) or not certificate_path.strip():
            raise ValueError("certificate_path is required")
        if not isinstance(private_key_path, str) or not private_key_path.strip():
            raise ValueError("private_key_path is required")
        certificate = str(Path(certificate_path).resolve(strict=True))
        private_key = str(Path(private_key_path).resolve(strict=True))
        context = ssl.create_default_context(cafile=self.server_ca)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certificate, private_key, password=private_key_password)
        with self._identity_lock:
            self.client_cert = certificate
            self.client_key = private_key
            self.client_key_password = private_key_password
            self.context = context

    @_serialize_sequence_send
    def send(self, heartbeat: NodeHeartbeat) -> HeartbeatReceipt:
        envelope = self.signer.sign(
            heartbeat, self.credential, nonce=secrets.token_urlsafe(24),
            message_id=str(uuid.uuid4()),
            sequence=self.sequence_store.next(heartbeat.node_id),
        )
        body = {
            "heartbeat": self.signer._body(heartbeat, envelope.key_id, envelope.nonce,
                envelope.message_id, envelope.sequence).decode(),
            "key_id": envelope.key_id, "nonce": envelope.nonce,
            "message_id": envelope.message_id, "sequence": envelope.sequence,
            "signature": envelope.signature,
        }
        request = Request(
            self.url, data=json.dumps(body, sort_keys=True).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        # Use a fresh TLS context for each connection so a listener restart
        # cannot keep a retired certificate chain alive in a long lived client.
        with self._identity_lock:
            context = ssl.create_default_context(cafile=self.server_ca)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(
                self.client_cert, self.client_key,
                password=self.client_key_password,
            )
            self.context = context
            cert_digest = hashlib.sha256(Path(self.client_cert).read_bytes()).hexdigest()
        try:
            with urlopen(request, context=context, timeout=self.timeout_seconds) as response:
                result = json.loads(response.read())
                if not result.get("accepted"):
                    raise RemoteDeliveryError("control plane did not accept heartbeat")
                lease = result.get("controller_lease") or {}
                return HeartbeatReceipt(
                    result["node_id"], int(result["sequence"]), True,
                    bool(result.get("duplicate")),
                    lease.get("controller_id"),
                    int(lease["epoch"]) if lease.get("epoch") is not None else None,
                    lease.get("lease_until"),
                )
        except HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:1000]
            raise RemoteDeliveryError(f"control plane returned HTTP {exc.code}: {detail}") from exc
        except (URLError, TimeoutError, socket.timeout, ssl.SSLError) as exc:
            tls_exc = exc.reason if isinstance(exc, URLError) else exc
            reason = getattr(tls_exc, "reason", None) or str(tls_exc)
            code = getattr(tls_exc, "verify_code", None)
            verify_message = getattr(tls_exc, "verify_message", None)
            details = (
                f"; tls_reason={reason}; verify_code={code}; "
                f"verify_message={verify_message}"
                if isinstance(tls_exc, ssl.SSLError) else ""
            )
            raise RemoteDeliveryError(
                f"heartbeat delivery failed: {exc}{details}; "
                f"client_certificate_sha256={cert_digest}; server_ca={self.server_ca}"
            ) from exc


class ControlPlaneHeartbeatHTTPServer:
    """mTLS endpoint for signed node heartbeats and observed workload state."""

    def __init__(
        self, receiver: NodeHeartbeatReceiver, *, host: str, port: int,
        server_cert: str, server_key: str, client_ca: str,
        max_body_bytes: int = 4 * 1024 * 1024,
        peer_identity_verifier: Optional[Callable[[bytes, str, str], bool]] = None,
        client_crl: Optional[str] = None,
        controller_lease_provider: Optional[Callable[[str], Any]] = None,
        on_heartbeat: Optional[Callable[[NodeHeartbeat, HeartbeatReceipt], None]] = None,
    ):
        if max_body_bytes < 1:
            raise ValueError("max_body_bytes must be positive")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_cert_chain(server_cert, server_key)
        self._tls_context = context
        self._server_cert = server_cert
        self._server_key = server_key
        self._client_ca = client_ca
        self._client_crl = client_crl
        context.load_verify_locations(cafile=client_ca)
        if client_crl:
            context.load_verify_locations(cafile=client_crl)
            context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
        self.peer_identity_verifier = peer_identity_verifier
        self.controller_lease_provider = controller_lease_provider
        if on_heartbeat is not None and not callable(on_heartbeat):
            raise ValueError("on_heartbeat must be callable")
        self.on_heartbeat = on_heartbeat
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def setup(self):
                super().setup()
                self.connection.settimeout(5.0)

            def do_POST(self):
                if self.path != "/v1/heartbeats":
                    self.send_error(404)
                    return
                if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
                    self.send_error(415)
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self.send_error(400)
                    return
                if length < 1 or length > outer.max_body_bytes:
                    self.send_error(413 if length > outer.max_body_bytes else 400)
                    return
                try:
                    body = json.loads(self.rfile.read(length))
                    envelope = outer._envelope_from_body(body)
                    outer._verify_peer_identity(
                        self, "node", envelope.heartbeat.node_id
                    )
                    receipt = outer.receiver.receive(envelope)
                    if receipt.accepted and not receipt.duplicate and outer.on_heartbeat is not None:
                        outer.on_heartbeat(envelope.heartbeat, receipt)
                    response = {
                        "node_id": receipt.node_id, "sequence": receipt.sequence,
                        "accepted": receipt.accepted, "duplicate": receipt.duplicate,
                    }
                    if outer.controller_lease_provider is not None:
                        lease = outer.controller_lease_provider(receipt.node_id)
                        if lease is not None:
                            response["controller_lease"] = {
                                "controller_id": lease.controller_id,
                                "epoch": lease.epoch,
                                "lease_until": lease.lease_until,
                            }
                    self._json(200, response)
                except PermissionError as exc:
                    self._json(403, {"error": str(exc)[:1000]})
                except (ValueError, KeyError, TypeError) as exc:
                    self._json(400, {"error": str(exc)[:1000]})
                except Exception:
                    self._json(500, {"error": "internal heartbeat receiver error"})

            def _json(self, status: int, value: Mapping[str, Any]):
                encoded = json.dumps(value, sort_keys=True).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, format, *args):
                return

        if on_heartbeat is not None and not callable(on_heartbeat):
            raise ValueError("on_heartbeat must be callable")
        self.max_body_bytes, self.receiver = max_body_bytes, receiver
        self.on_heartbeat = on_heartbeat
        self.server = ReloadableTLSHTTPServer((host, port), Handler, tls_context=context)
        # server_close waits for in-flight receivers so restart cannot leave an
        # old handler racing the replacement server's durable replay state.
        self.server.daemon_threads = False
        

    @property
    def address(self):
        return self.server.server_address

    def serve_forever(self):
        self.server.serve_forever()

    def shutdown(self):
        self.server.shutdown()
        self.server.server_close()

    def reload_client_crl(self, client_crl: str) -> None:
        """Atomically replace the client CA/CRL trust context for new handshakes."""
        context = _reload_mtls_server_crl(
            self.server,
            server_cert=self._server_cert,
            server_key=self._server_key,
            client_ca=self._client_ca,
            client_crl=client_crl,
        )
        self._tls_context = context
        self._client_crl = client_crl


    def _verify_peer_identity(
        self, handler: BaseHTTPRequestHandler, kind: str, identity_id: str,
    ) -> None:
        verifier = getattr(self, "peer_identity_verifier", None)
        if verifier is None:
            return
        certificate_der = handler.connection.getpeercert(binary_form=True)
        if not certificate_der or not verifier(
            certificate_der, kind, identity_id,
        ):
            raise PermissionError("mTLS peer certificate identity does not match signed identity")

    @staticmethod
    def _envelope_from_body(body: Mapping[str, Any]) -> SignedHeartbeatEnvelope:
        signed_body = json.loads(body["heartbeat"])
        data = signed_body["heartbeat"]
        if (
            not isinstance(data["capabilities"], list)
            or any(not isinstance(item, str) or not item.strip() for item in data["capabilities"])
            or not isinstance(data["health"], dict)
            or not isinstance(data["actual_states"], list)
        ):
            raise ValueError("heartbeat capabilities, health, or actual_states have invalid types")
        actual_states = []
        for state in data["actual_states"]:
            if not isinstance(state, dict) or not isinstance(state.get("resources"), list):
                raise ValueError("heartbeat actual-state envelope is malformed")
            resources = []
            for item in state["resources"]:
                if not isinstance(item, dict) or not isinstance(item.get("resource"), dict) or not isinstance(item.get("spec"), dict):
                    raise ValueError("heartbeat resource observation is malformed")
                resource = item["resource"]
                resources.append(ResourceState(
                    ResourceRef(
                        resource_id=resource["resource_id"],
                        resource_type=resource["resource_type"],
                        provider=resource["provider"],
                        ownership=Ownership(resource["ownership"]),
                        metadata=resource["metadata"],
                    ),
                    item["spec"],
                ))
            actual_states.append(ActualState(
                tuple(resources), scope=state["scope"],
                contract_version=state["contract_version"],
                observed_at=state["observed_at"],
            ))
        heartbeat = NodeHeartbeat(
            node_id=data["node_id"], sent_at=data["sent_at"],
            capabilities=tuple(data["capabilities"]), health=data["health"],
            actual_states=tuple(actual_states),
        )
        if not isinstance(body["sequence"], int) or isinstance(body["sequence"], bool):
            raise ValueError("heartbeat sequence must be an integer")
        if (
            not isinstance(body["sequence"], int) or isinstance(body["sequence"], bool)
            or not isinstance(signed_body["sequence"], int)
            or isinstance(signed_body["sequence"], bool)
        ):
            raise ValueError("heartbeat sequence must be an integer")
        if (
            signed_body["key_id"] != body["key_id"]
            or signed_body["nonce"] != body["nonce"]
            or signed_body["message_id"] != body["message_id"]
            or signed_body["sequence"] != body["sequence"]
        ):
            raise ValueError("heartbeat envelope metadata mismatch")
        return SignedHeartbeatEnvelope(
            heartbeat, body["key_id"], body["nonce"], body["message_id"],
            body["sequence"], body["signature"],
        )


class NodeCommandHTTPServer:
    """HTTPS endpoint requiring a client certificate signed by a trusted CA."""

    def __init__(
        self,
        receiver: NodeCommandReceiver,
        *,
        host: str,
        port: int,
        server_cert: str,
        server_key: str,
        client_ca: str,
        server_key_password: str | bytes | None = None,
        max_body_bytes: int = 1024 * 1024,
        artifact_receiver: Any = None,
        max_artifact_bytes: int = 10 * 1024 * 1024 * 1024,
        artifact_timeout_seconds: float = 60.0,
        peer_identity_verifier: Optional[Callable[[bytes, str, str], bool]] = None,
        client_crl: Optional[str] = None,
        backup_provider: Any = None,
        node_credential: Optional[AgentCredential] = None,
        max_backup_bytes: int = 1024 * 1024 * 1024 * 1024,
        backup_signer: Optional[BackupExportSigner] = None,
    ):
        if (
            max_body_bytes < 1 or max_artifact_bytes < 1
            or artifact_timeout_seconds <= 0 or max_backup_bytes < 1
        ):
            raise ValueError("HTTP body limits and artifact timeout must be positive")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_cert_chain(server_cert, server_key, password=server_key_password)
        self._tls_context = context
        self._server_cert = server_cert
        self._server_key = server_key
        self._server_key_password = server_key_password
        self._client_ca = client_ca
        self._client_crl = client_crl
        context.load_verify_locations(cafile=client_ca)
        if client_crl:
            context.load_verify_locations(cafile=client_crl)
            context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
        self.max_body_bytes = max_body_bytes
        self.max_artifact_bytes = max_artifact_bytes
        self.artifact_timeout_seconds = float(artifact_timeout_seconds)
        self.receiver = receiver
        self.artifact_receiver = artifact_receiver
        self.peer_identity_verifier = peer_identity_verifier
        self.backup_provider = backup_provider
        self.node_credential = node_credential
        self.max_backup_bytes = max_backup_bytes
        self.backup_signer = backup_signer or BackupExportSigner()

        outer = self

        class Handler(BaseHTTPRequestHandler):
            def setup(self):
                super().setup()
                self.connection.settimeout(5.0)

            def do_GET(self):
                if urlsplit(self.path).path.startswith("/v1/backups/"):
                    outer._handle_backup(self)
                    return
                self.send_error(404)

            def do_POST(self):
                if self.path == "/v1/backups/import":
                    outer._handle_backup_import(self)
                    return
                if self.path == "/v1/artifacts":
                    outer._handle_artifact(self)
                    return
                if self.path != "/v1/commands":
                    self.send_error(404)
                    return
                if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
                    self.send_error(415)
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self.send_error(400)
                    return
                if length < 1 or length > outer.max_body_bytes:
                    self.send_error(413 if length > outer.max_body_bytes else 400)
                    return
                try:
                    raw = self.rfile.read(length)
                    body = json.loads(raw)
                    envelope = outer._envelope_from_body(body)
                    outer._verify_peer_identity(self, "controller", envelope.command.controller_id)
                    result = outer.receiver.receive(envelope)
                    response = {
                        "command_id": result.command_id,
                        "accepted": result.accepted,
                        "duplicate": result.duplicate,
                        "accepted_at": result.accepted_at,
                        "acknowledgement": {
                            "status": result.acknowledgement.status.value,
                            "acknowledged_at": result.acknowledgement.acknowledged_at,
                            "correlation_id": result.acknowledgement.correlation_id,
                            "detail": result.acknowledgement.detail,
                        },
                    }
                    self._json(200, response)
                except PermissionError as exc:
                    self._json(403, {"error": str(exc)[:1000]})
                except (ValueError, KeyError, TypeError) as exc:
                    self._json(400, {"error": str(exc)[:1000]})
                except Exception:
                    self._json(500, {"error": "internal command receiver error"})

            def _json(self, status: int, value: Mapping[str, Any]):
                encoded = json.dumps(value, sort_keys=True).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, format, *args):
                return

        self.server = ReloadableTLSHTTPServer((host, port), Handler, tls_context=context)
        self.server.daemon_threads = True
        

    @property
    def address(self):
        return self.server.server_address

    def serve_forever(self):
        self.server.serve_forever()

    def shutdown(self):
        self.server.shutdown()
        self.server.server_close()

    def reload_tls_identity(
        self, certificate_path: str, private_key_path: str, *,
        private_key_password: str | bytes | None = None,
    ) -> None:
        """Reload the server identity for new TLS handshakes on the existing listener."""
        if not isinstance(certificate_path, str) or not certificate_path.strip():
            raise ValueError("certificate_path is required")
        if not isinstance(private_key_path, str) or not private_key_path.strip():
            raise ValueError("private_key_path is required")
        # The listening SSLSocket retains this SSLContext object. Updating its
        # certificate chain affects new handshakes without dropping accepted
        # connections or rebinding the node command port.
        self._tls_context.load_cert_chain(
            certificate_path, private_key_path, password=private_key_password
        )
        self._server_cert = certificate_path
        self._server_key = private_key_path
        self._server_key_password = private_key_password


    def reload_client_crl(self, client_crl: str) -> None:
        """Reload the controller client CA/CRL trust context for new handshakes."""
        context = _reload_mtls_server_crl(
            self.server,
            server_cert=self._server_cert,
            server_key=self._server_key,
            client_ca=self._client_ca,
            client_crl=client_crl,
            server_key_password=self._server_key_password,
        )
        self._tls_context = context
        self._client_crl = client_crl

    def _verify_peer_identity(
        self, handler: BaseHTTPRequestHandler, kind: str, identity_id: str,
    ) -> None:
        verifier = getattr(self, "peer_identity_verifier", None)
        if verifier is None:
            return
        certificate_der = handler.connection.getpeercert(binary_form=True)
        if not certificate_der or not verifier(
            certificate_der, kind, identity_id,
        ):
            raise PermissionError("mTLS peer certificate identity does not match signed identity")

    def _handle_artifact(self, handler: BaseHTTPRequestHandler) -> None:
        handler.connection.settimeout(self.artifact_timeout_seconds)
        if self.artifact_receiver is None:
            handler.send_error(404)
            return
        if handler.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/octet-stream":
            handler.send_error(415)
            return
        try:
            length = int(handler.headers.get("Content-Length", "0"))
        except ValueError:
            handler.send_error(400)
            return
        if length < 1 or length > self.max_artifact_bytes:
            handler.send_error(413 if length > self.max_artifact_bytes else 400)
            return
        try:
            envelope = self._artifact_envelope_from_headers(handler.headers)
            self._verify_peer_identity(handler, "controller", envelope.controller_id)
            receipt = self.artifact_receiver.receive_stream(
                envelope, handler.rfile, content_length=length,
            )
            handler._json(200, {
                "accepted": True,
                "node_id": receipt.node_id,
                "artifact_id": receipt.artifact_id,
                "archive_sha256": receipt.archive_sha256,
                "size_bytes": receipt.size_bytes,
            })
        except PermissionError as exc:
            handler._json(403, {"error": str(exc)[:1000]})
        except ArtifactTransferError as exc:
            handler._json(422, {"error": str(exc)[:1000]})
        except (ValueError, KeyError, TypeError) as exc:
            handler._json(400, {"error": str(exc)[:1000]})
        except Exception:
            handler._json(500, {"error": "internal artifact receiver error"})

    def _handle_backup(self, handler: BaseHTTPRequestHandler) -> None:
        if self.backup_provider is None or self.node_credential is None:
            handler.send_error(404)
            return
        try:
            parsed = urlsplit(handler.path)
            backup_id = unquote(parsed.path[len("/v1/backups/"):])
            scopes = parse_qs(parsed.query, keep_blank_values=True).get("scope", [])
            if (
                not backup_id or "/" in backup_id or len(scopes) != 1
                or not scopes[0] or len(scopes[0]) > 256
            ):
                raise ValueError("backup ID and exactly one scope query parameter are required")
            required_headers = {
                "controller_id": handler.headers.get("X-AEGIS-Controller"),
                "key_id": handler.headers.get("X-AEGIS-Key-ID"),
                "nonce": handler.headers.get("X-AEGIS-Nonce"),
                "message_id": handler.headers.get("X-AEGIS-Message-ID"),
                "sequence": handler.headers.get("X-AEGIS-Sequence"),
                "issued_at": handler.headers.get("X-AEGIS-Issued-At"),
                "deadline": handler.headers.get("X-AEGIS-Deadline"),
                "signature": handler.headers.get("X-AEGIS-Signature"),
            }
            if any(not isinstance(value, str) or not value.strip() for value in required_headers.values()):
                raise ValueError("backup export authentication headers are incomplete")
            try:
                sequence = int(required_headers["sequence"])
            except ValueError as exc:
                raise ValueError("backup export sequence must be an integer") from exc
            request = BackupExportRequest(
                node_id=self.receiver.node_id,
                controller_id=required_headers["controller_id"],
                backup_id=backup_id,
                scope=scopes[0],
                key_id=required_headers["key_id"],
                nonce=required_headers["nonce"],
                message_id=required_headers["message_id"],
                sequence=sequence,
                issued_at=required_headers["issued_at"],
                deadline=required_headers["deadline"],
                signature=required_headers["signature"],
            )
            self._verify_peer_identity(handler, "controller", request.controller_id)
            now = datetime.now(timezone.utc)
            try:
                issued_at = datetime.fromisoformat(request.issued_at)
                deadline = datetime.fromisoformat(request.deadline)
            except ValueError as exc:
                raise ValueError("backup export timestamps are invalid") from exc
            if (
                issued_at.tzinfo is None or deadline.tzinfo is None
                or issued_at.astimezone(timezone.utc) > now + timedelta(seconds=30)
                or deadline.astimezone(timezone.utc) <= now
                or deadline.astimezone(timezone.utc) <= issued_at.astimezone(timezone.utc)
                or (deadline - issued_at).total_seconds() > 60
            ):
                raise PermissionError("backup export request is expired or outside its time window")
            credential = self.receiver.credentials.get(
                request.controller_id, request.key_id
            )
            if (
                credential.node_id != request.controller_id or credential.revoked
                or (credential.expires_at and (
                    datetime.fromisoformat(credential.expires_at).tzinfo is None
                    or datetime.fromisoformat(credential.expires_at).astimezone(timezone.utc) <= now
                ))
            ):
                raise PermissionError("controller backup-export credential is invalid or expired")
            if not self.backup_signer.verify_request(request, credential):
                raise PermissionError("backup export request signature is invalid")
            try:
                self.receiver.replay_guard.accept(
                    request.controller_id, request.nonce,
                    expires_at=deadline.astimezone(timezone.utc),
                    now=now, message_id=request.message_id, sequence=request.sequence,
                )
            except ValueError as exc:
                raise PermissionError("backup export replay was rejected") from exc

            backup = self.backup_provider.get_backup(backup_id)
            if backup.scope != request.scope:
                raise PermissionError("backup does not belong to the requested project scope")
            archive_path = Path(backup.archive_path)
            if archive_path.is_symlink() or not archive_path.is_file():
                raise BackupTransferError("backup archive is unavailable")
            if backup.size_bytes < 1 or backup.size_bytes > self.max_backup_bytes:
                raise BackupTransferError("backup archive exceeds the configured transfer limit")
            hasher = hashlib.sha256()
            with archive_path.open("rb") as source:
                size = 0
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    size += len(chunk)
                    hasher.update(chunk)
                if size != backup.size_bytes or not hmac.compare_digest(
                    hasher.hexdigest(), backup.sha256
                ):
                    raise BackupTransferError("backup archive integrity check failed")

            node_credential = self.node_credential
            if (
                node_credential.node_id != self.receiver.node_id or node_credential.revoked
                or (node_credential.expires_at and (
                    datetime.fromisoformat(node_credential.expires_at).tzinfo is None
                    or datetime.fromisoformat(node_credential.expires_at).astimezone(timezone.utc) <= now
                ))
            ):
                raise PermissionError("node backup signing credential is invalid or expired")
            signature = self.backup_signer.sign_response(
                node_id=self.receiver.node_id,
                backup_id=backup_id,
                scope=request.scope,
                archive_sha256=backup.sha256,
                size_bytes=backup.size_bytes,
                encryption_key_id=backup.encryption_key_id,
                request_message_id=request.message_id,
                credential=node_credential,
            )
            handler.send_response(200)
            handler.send_header("Content-Type", "application/octet-stream")
            handler.send_header("Content-Length", str(backup.size_bytes))
            handler.send_header("Cache-Control", "no-store")
            handler.send_header("X-AEGIS-Node-ID", self.receiver.node_id)
            handler.send_header("X-AEGIS-Backup-ID", backup_id)
            handler.send_header("X-AEGIS-Scope", request.scope)
            handler.send_header("X-AEGIS-SHA256", backup.sha256)
            handler.send_header("X-AEGIS-Key-ID", node_credential.key_id)
            handler.send_header("X-AEGIS-Request-Message-ID", request.message_id)
            handler.send_header("X-AEGIS-Signature", signature)
            if backup.encryption_key_id:
                handler.send_header("X-AEGIS-Encryption-Key-ID", backup.encryption_key_id)
            handler.end_headers()
            with archive_path.open("rb") as source:
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    handler.wfile.write(chunk)
        except PermissionError as exc:
            self._json_error(handler, 403, str(exc))
        except BackupTransferError as exc:
            self._json_error(handler, 422, str(exc))
        except (ValueError, KeyError, TypeError) as exc:
            self._json_error(handler, 400, str(exc))
        except Exception:
            self._json_error(handler, 500, "internal backup export error")

    def _handle_backup_import(self, handler: BaseHTTPRequestHandler) -> None:
        handler.connection.settimeout(self.artifact_timeout_seconds)
        if self.backup_provider is None or self.node_credential is None:
            handler.send_error(404)
            return
        if handler.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/octet-stream":
            handler.send_error(415)
            return
        try:
            content_length = int(handler.headers.get("Content-Length", "0"))
        except ValueError:
            handler.send_error(400)
            return
        if content_length < 1 or content_length > self.max_backup_bytes:
            handler.send_error(413 if content_length > self.max_backup_bytes else 400)
            return
        temporary = None
        try:
            values = {
                "controller_id": handler.headers.get("X-AEGIS-Controller"),
                "key_id": handler.headers.get("X-AEGIS-Key-ID"),
                "nonce": handler.headers.get("X-AEGIS-Nonce"),
                "message_id": handler.headers.get("X-AEGIS-Message-ID"),
                "sequence": handler.headers.get("X-AEGIS-Sequence"),
                "issued_at": handler.headers.get("X-AEGIS-Issued-At"),
                "deadline": handler.headers.get("X-AEGIS-Deadline"),
                "signature": handler.headers.get("X-AEGIS-Signature"),
                "backup_id": handler.headers.get("X-AEGIS-Backup-ID"),
                "scope": handler.headers.get("X-AEGIS-Scope"),
                "archive_sha256": handler.headers.get("X-AEGIS-SHA256"),
                "size_bytes": handler.headers.get("X-AEGIS-Size"),
            }
            if any(not isinstance(value, str) or not value.strip() for value in values.values()):
                raise ValueError("backup import authentication and metadata headers are incomplete")
            backup_id = values["backup_id"]
            scope = values["scope"]
            digest = values["archive_sha256"]
            if (
                not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", backup_id)
                or len(scope) > 256
                or not re.fullmatch(r"[0-9a-f]{64}", digest)
            ):
                raise ValueError("backup import ID, scope, or SHA-256 is invalid")
            try:
                sequence = int(values["sequence"])
                size_bytes = int(values["size_bytes"])
            except ValueError as exc:
                raise ValueError("backup import sequence and size must be integers") from exc
            if size_bytes != content_length or size_bytes > self.max_backup_bytes:
                raise ValueError("backup import size does not match Content-Length")
            encryption_key_id = handler.headers.get("X-AEGIS-Encryption-Key-ID") or None
            if encryption_key_id is not None and (
                not encryption_key_id.strip() or len(encryption_key_id) > 128
            ):
                raise ValueError("backup encryption key ID is invalid")
            request = BackupImportRequest(
                node_id=self.receiver.node_id,
                controller_id=values["controller_id"],
                backup_id=backup_id,
                scope=scope,
                archive_sha256=digest,
                size_bytes=size_bytes,
                encryption_key_id=encryption_key_id,
                key_id=values["key_id"],
                nonce=values["nonce"],
                message_id=values["message_id"],
                sequence=sequence,
                issued_at=values["issued_at"],
                deadline=values["deadline"],
                signature=values["signature"],
            )
            self._verify_peer_identity(handler, "controller", request.controller_id)
            now = datetime.now(timezone.utc)
            try:
                issued_at = datetime.fromisoformat(request.issued_at)
                deadline = datetime.fromisoformat(request.deadline)
            except ValueError as exc:
                raise ValueError("backup import timestamps are invalid") from exc
            if (
                issued_at.tzinfo is None or deadline.tzinfo is None
                or issued_at.astimezone(timezone.utc) > now + timedelta(seconds=30)
                or deadline.astimezone(timezone.utc) <= now
                or deadline.astimezone(timezone.utc) <= issued_at.astimezone(timezone.utc)
                or (deadline - issued_at).total_seconds() > 60
            ):
                raise PermissionError("backup import request is expired or outside its time window")
            try:
                credential = self.receiver.credentials.get(
                    request.controller_id, request.key_id
                )
            except KeyError as exc:
                raise PermissionError("backup import controller credential is unavailable") from exc
            if (
                credential.node_id != request.controller_id or credential.revoked
                or (credential.expires_at and (
                    datetime.fromisoformat(credential.expires_at).tzinfo is None
                    or datetime.fromisoformat(credential.expires_at).astimezone(timezone.utc) <= now
                ))
            ):
                raise PermissionError("backup import controller credential is invalid or expired")
            if not self.backup_signer.verify_import_request(request, credential):
                raise PermissionError("backup import request signature is invalid")
            try:
                self.receiver.replay_guard.accept(
                    request.controller_id, request.nonce,
                    expires_at=deadline.astimezone(timezone.utc),
                    now=now, message_id=request.message_id, sequence=request.sequence,
                )
            except ValueError as exc:
                raise PermissionError("backup import replay was rejected") from exc

            fd, name = tempfile.mkstemp(
                prefix=".remote-backup-import-", suffix=".tar",
                dir=self.backup_provider.imports_dir,
            )
            temporary = Path(name)
            hasher = hashlib.sha256()
            remaining = size_bytes
            with os.fdopen(fd, "wb") as output:
                while remaining:
                    chunk = handler.rfile.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise BackupTransferError("backup import stream ended before Content-Length")
                    output.write(chunk)
                    hasher.update(chunk)
                    remaining -= len(chunk)
                output.flush()
                os.fsync(output.fileno())
            if not hmac.compare_digest(hasher.hexdigest(), digest):
                raise BackupTransferError("backup import SHA-256 does not match signed metadata")
            if encrypted_backup_key_id(temporary) != encryption_key_id:
                raise BackupTransferError(
                    "backup import encryption key ID does not match the archive"
                )

            existing = next((
                item for item in self.backup_provider.list_backups(scope)
                if item.backup_id == backup_id
            ), None)
            duplicate = existing is not None
            if existing is not None:
                if (
                    existing.sha256 != digest or existing.size_bytes != size_bytes
                    or existing.encryption_key_id != encryption_key_id
                ):
                    raise VolumeConflictError(
                        "destination backup ID already exists with different archive content"
                    )
                imported = existing
            else:
                imported = self.backup_provider.import_backup(
                    str(temporary), backup_id,
                    expected_sha256=digest, scope=scope,
                )
            if (
                imported.sha256 != digest or imported.size_bytes != size_bytes
                or imported.encryption_key_id != encryption_key_id
            ):
                raise BackupTransferError("imported backup metadata does not match the signed request")

            node_credential = self.node_credential
            if (
                node_credential.node_id != self.receiver.node_id or node_credential.revoked
                or (node_credential.expires_at and (
                    datetime.fromisoformat(node_credential.expires_at).tzinfo is None
                    or datetime.fromisoformat(node_credential.expires_at).astimezone(timezone.utc) <= now
                ))
            ):
                raise PermissionError("destination node signing credential is invalid or expired")
            signature = self.backup_signer.sign_response(
                node_id=self.receiver.node_id,
                backup_id=backup_id,
                scope=scope,
                archive_sha256=digest,
                size_bytes=size_bytes,
                encryption_key_id=encryption_key_id,
                request_message_id=request.message_id,
                credential=node_credential,
            )
            payload = {
                "node_id": self.receiver.node_id,
                "backup_id": backup_id,
                "scope": scope,
                "archive_sha256": digest,
                "size_bytes": size_bytes,
                "encryption_key_id": encryption_key_id,
                "key_id": node_credential.key_id,
                "request_message_id": request.message_id,
                "signature": signature,
                "duplicate": duplicate,
            }
            encoded = json.dumps(payload, sort_keys=True).encode()
            handler.send_response(200 if duplicate else 201)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(encoded)))
            handler.send_header("Cache-Control", "no-store")
            handler.end_headers()
            handler.wfile.write(encoded)
        except PermissionError as exc:
            self._json_error(handler, 403, str(exc))
        except VolumeConflictError as exc:
            self._json_error(handler, 409, str(exc))
        except (BackupTransferError, BackupEncryptionError, StorageError) as exc:
            self._json_error(handler, 422, str(exc))
        except (ValueError, KeyError, TypeError) as exc:
            self._json_error(handler, 400, str(exc))
        except Exception:
            self._json_error(handler, 500, "internal backup import error")
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    @staticmethod
    def _json_error(handler: BaseHTTPRequestHandler, status: int, message: str) -> None:
        encoded = json.dumps({"error": message[:1000]}).encode()
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(encoded)))
        handler.send_header("Cache-Control", "no-store")
        handler.end_headers()
        handler.wfile.write(encoded)

    @staticmethod
    def _artifact_envelope_from_headers(headers) -> ArtifactTransferEnvelope:
        required = {
            "target_node_id": "X-AEGIS-Target-Node",
            "controller_id": "X-AEGIS-Controller",
            "artifact_id": "X-AEGIS-Artifact-ID",
            "archive_sha256": "X-AEGIS-Archive-SHA256",
            "size_bytes": "X-AEGIS-Size",
            "key_id": "X-AEGIS-Key-ID",
            "nonce": "X-AEGIS-Nonce",
            "message_id": "X-AEGIS-Message-ID",
            "sequence": "X-AEGIS-Sequence",
            "signature": "X-AEGIS-Signature",
        }
        values = {name: headers.get(header) for name, header in required.items()}
        if any(value is None or not value.strip() for value in values.values()):
            raise ValueError("artifact transfer metadata headers are incomplete")
        try:
            values["size_bytes"] = int(values["size_bytes"])
            values["sequence"] = int(values["sequence"])
        except ValueError as exc:
            raise ValueError("artifact transfer size and sequence must be integers") from exc
        return ArtifactTransferEnvelope(**values)

    @staticmethod
    def _envelope_from_body(body: Mapping[str, Any]) -> SignedCommandEnvelope:
        command_data = body["command"]
        for field in ("workload_generation", "controller_epoch", "sequence"):
            value = command_data[field] if field != "sequence" else body[field]
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValueError(f"{field} must be an integer")
        command = AgentCommand(
            target_node_id=command_data["target_node_id"],
            workload_id=command_data["workload_id"],
            workload_generation=int(command_data["workload_generation"]),
            operation=AgentOperation(command_data["operation"]),
            controller_id=command_data["controller_id"],
            controller_epoch=int(command_data["controller_epoch"]),
            idempotency_key=command_data["idempotency_key"],
            correlation_id=command_data["correlation_id"],
            issued_at=command_data["issued_at"],
            deadline=command_data["deadline"],
            payload=command_data["payload"],
            command_id=command_data["command_id"],
            schema_version=command_data["schema_version"],
        )
        return SignedCommandEnvelope(
            command=command,
            key_id=body["key_id"],
            nonce=body["nonce"],
            message_id=body["message_id"],
            sequence=int(body["sequence"]),
            controller_lease_until=body["controller_lease_until"],
            signature=body["signature"],
        )


class NodeCommandHTTPClient:
    """HTTPS client presenting a client certificate and verifying the node CA."""

    def __init__(
        self,
        base_url: str,
        *,
        server_ca: str,
        client_cert: str,
        client_key: str,
        timeout_seconds: float = 10.0,
    ):
        if not base_url.startswith("https://"):
            raise ValueError("remote node command transport requires HTTPS")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.url = base_url.rstrip("/") + "/v1/commands"
        self.timeout_seconds = timeout_seconds
        self.context = ssl.create_default_context(cafile=server_ca)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(client_cert, client_key)

    def send(self, envelope: SignedCommandEnvelope) -> Mapping[str, Any]:
        body = {
            "command": {
                "target_node_id": envelope.command.target_node_id,
                "workload_id": envelope.command.workload_id,
                "workload_generation": envelope.command.workload_generation,
                "operation": envelope.command.operation.value,
                "controller_id": envelope.command.controller_id,
                "controller_epoch": envelope.command.controller_epoch,
                "idempotency_key": envelope.command.idempotency_key,
                "correlation_id": envelope.command.correlation_id,
                "issued_at": envelope.command.issued_at,
                "deadline": envelope.command.deadline,
                "payload": dict(envelope.command.payload),
                "command_id": envelope.command.command_id,
                "schema_version": envelope.command.schema_version,
            },
            "key_id": envelope.key_id,
            "nonce": envelope.nonce,
            "message_id": envelope.message_id,
            "sequence": envelope.sequence,
            "controller_lease_until": envelope.controller_lease_until,
            "signature": envelope.signature,
        }
        request = Request(
            self.url, data=json.dumps(body, sort_keys=True).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        try:
            with urlopen(request, context=self.context, timeout=self.timeout_seconds) as response:
                return json.loads(response.read())
        except HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:1000]
            raise RemoteDeliveryError(f"node returned HTTP {exc.code}: {detail}") from exc
        except (URLError, TimeoutError, socket.timeout, ssl.SSLError) as exc:
            raise RemoteDeliveryError(f"remote node delivery failed: {exc}") from exc


class RemoteNodeInbox:
    """Adapter with the AgentCommandInbox.accept shape for OutboxDispatcher."""

    def __init__(
        self,
        *,
        node_id: str,
        client: NodeCommandHTTPClient,
        credential: AgentCredential,
        sequence_store: SQLiteSequenceStore,
        controller_lease: Callable[[], tuple[str, int, str]],
        signer: Optional[CommandEnvelopeSigner] = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ):
        self.node_id, self.client = node_id, client
        self.credential, self.sequence_store = credential, sequence_store
        self.controller_lease = controller_lease
        self.signer = signer or CommandEnvelopeSigner()
        self.clock = clock

    @_serialize_sequence_send
    def accept(
        self,
        command: AgentCommand,
        *,
        current_controller_id: str,
        current_controller_epoch: int,
        now: Optional[datetime] = None,
    ) -> CommandAcceptance:
        if command.target_node_id != self.node_id:
            raise PermissionError("remote inbox is bound to a different node")
        controller_id, epoch, lease_until = self.controller_lease()
        if (
            controller_id != current_controller_id
            or epoch != current_controller_epoch
            or command.controller_id != controller_id
            or command.controller_epoch != epoch
        ):
            raise PermissionError("remote command does not match the live controller fence")
        current = now or self.clock()
        if current.tzinfo is None:
            raise ValueError("remote inbox clock must be timezone-aware")
        parsed_lease = datetime.fromisoformat(lease_until)
        if parsed_lease.tzinfo is None:
            raise ValueError("controller lease expiry must include a timezone")
        if parsed_lease.astimezone(timezone.utc) <= current.astimezone(timezone.utc):
            raise PermissionError("controller lease has expired")
        envelope = self.signer.sign(
            command, self.credential,
            nonce=secrets.token_urlsafe(24),
            message_id=str(uuid.uuid4()),
            sequence=self.sequence_store.next(self.node_id),
            controller_lease_until=lease_until,
        )
        response = self.client.send(envelope)
        ack = response["acknowledgement"]
        return CommandAcceptance(
            command_id=response["command_id"],
            accepted=bool(response["accepted"]),
            duplicate=bool(response["duplicate"]),
            accepted_at=response["accepted_at"],
            acknowledgement=AgentCommandAcknowledgement(
                command_id=response["command_id"],
                node_id=self.node_id,
                workload_id=command.workload_id,
                workload_generation=command.workload_generation,
                controller_epoch=command.controller_epoch,
                status=AcknowledgementStatus(ack["status"]),
                acknowledged_at=ack["acknowledged_at"],
                correlation_id=ack["correlation_id"],
                detail=ack.get("detail"),
            ),
        )
