"""Authenticated streaming transfer of immutable OCI image archives."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import http.client
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import tempfile
import threading
import uuid
from typing import Any, BinaryIO, Mapping
from urllib.parse import urlsplit

from .secure_transport import AgentCredential, CredentialProvider, ReplayGuard


_IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
_ARCHIVE_SHA256 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class ArtifactTransferEnvelope:
    target_node_id: str
    controller_id: str
    artifact_id: str
    archive_sha256: str
    size_bytes: int
    key_id: str
    nonce: str
    message_id: str
    sequence: int
    signature: str


@dataclass(frozen=True)
class ArtifactTransferReceipt:
    node_id: str
    artifact_id: str
    archive_sha256: str
    size_bytes: int
    imported: bool


class ArtifactTransferError(RuntimeError):
    """An OCI artifact transfer failed or could not be verified."""


class ArtifactTransferSigner:
    @staticmethod
    def _body(
        target_node_id: str, controller_id: str, artifact_id: str,
        archive_sha256: str, size_bytes: int, key_id: str, nonce: str,
        message_id: str, sequence: int,
    ) -> bytes:
        return json.dumps({
            "schema_version": "1.0",
            "target_node_id": target_node_id,
            "controller_id": controller_id,
            "artifact_id": artifact_id,
            "archive_sha256": archive_sha256,
            "size_bytes": size_bytes,
            "key_id": key_id,
            "nonce": nonce,
            "message_id": message_id,
            "sequence": sequence,
        }, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def sign(
        self, *, target_node_id: str, artifact_id: str, archive_sha256: str,
        size_bytes: int, credential: AgentCredential, sequence: int,
        nonce: str | None = None, message_id: str | None = None,
    ) -> ArtifactTransferEnvelope:
        nonce = nonce or secrets.token_urlsafe(24)
        message_id = message_id or str(uuid.uuid4())
        body = self._body(
            target_node_id, credential.node_id, artifact_id, archive_sha256,
            size_bytes, credential.key_id, nonce, message_id, sequence,
        )
        signature = hmac.new(credential.secret, body, hashlib.sha256).hexdigest()
        return ArtifactTransferEnvelope(
            target_node_id, credential.node_id, artifact_id, archive_sha256,
            size_bytes, credential.key_id, nonce, message_id, sequence, signature,
        )

    def verify(
        self, envelope: ArtifactTransferEnvelope, credential: AgentCredential,
    ) -> bool:
        expected = hmac.new(
            credential.secret,
            self._body(
                envelope.target_node_id, envelope.controller_id,
                envelope.artifact_id, envelope.archive_sha256,
                envelope.size_bytes, envelope.key_id, envelope.nonce,
                envelope.message_id, envelope.sequence,
            ),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(expected, envelope.signature)


class NodeArtifactReceiver:
    """Verify, stream, checksum, and import an OCI archive on its target node."""

    def __init__(
        self, *, local_node_id: str, credentials: CredentialProvider,
        replay_guard: ReplayGuard, runtime: Any, storage_dir: str,
        max_archive_bytes: int = 10 * 1024 * 1024 * 1024,
        max_age_seconds: int = 900,
        temporary_file_max_age_seconds: int = 3600,
        minimum_free_bytes: int = 256 * 1024 * 1024,
        clock=lambda: datetime.now(timezone.utc),
        signer: ArtifactTransferSigner | None = None,
    ):
        if not isinstance(local_node_id, str) or not local_node_id.strip():
            raise ValueError("local_node_id is required")
        if not isinstance(max_archive_bytes, int) or isinstance(max_archive_bytes, bool) or max_archive_bytes < 1:
            raise ValueError("max_archive_bytes must be positive")
        if not isinstance(max_age_seconds, int) or isinstance(max_age_seconds, bool) or max_age_seconds < 1:
            raise ValueError("max_age_seconds must be positive")
        if not isinstance(temporary_file_max_age_seconds, int) or isinstance(temporary_file_max_age_seconds, bool) or temporary_file_max_age_seconds < 1:
            raise ValueError("temporary_file_max_age_seconds must be a positive integer")
        if not isinstance(minimum_free_bytes, int) or isinstance(minimum_free_bytes, bool) or minimum_free_bytes < 0:
            raise ValueError("minimum_free_bytes must be a non-negative integer")
        if not callable(clock):
            raise ValueError("clock must be callable")
        self.local_node_id = local_node_id
        self.credentials = credentials
        self.replay_guard = replay_guard
        self.runtime = runtime
        self.storage_dir = Path(storage_dir).expanduser().resolve()
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.storage_dir, 0o700)
        except OSError:
            pass
        self.max_archive_bytes = max_archive_bytes
        self.max_age_seconds = max_age_seconds
        self.temporary_file_max_age_seconds = temporary_file_max_age_seconds
        self.minimum_free_bytes = minimum_free_bytes
        self._reservation_lock = threading.Lock()
        self._reserved_bytes = 0
        self.clock = clock
        self.signer = signer or ArtifactTransferSigner()
        self.cleanup_stale_temporary_files()

    def cleanup_stale_temporary_files(self) -> tuple[str, ...]:
        """Remove only old receiver-owned archive temps after a process restart."""
        now = self.clock()
        if not isinstance(now, datetime) or now.tzinfo is None:
            raise ValueError("artifact receiver clock must return a timezone-aware datetime")
        cutoff = now.timestamp() - self.temporary_file_max_age_seconds
        removed = []
        for candidate in self.storage_dir.glob("aegis-artifact-*.tar"):
            try:
                if candidate.is_symlink() or not candidate.is_file():
                    continue
                metadata = candidate.stat(follow_symlinks=False)
                if metadata.st_mtime > cutoff:
                    continue
                candidate.unlink()
                removed.append(candidate.name)
            except FileNotFoundError:
                continue
        return tuple(removed)

    def receive_stream(
        self, envelope: ArtifactTransferEnvelope, stream: BinaryIO,
        *, content_length: int,
    ) -> ArtifactTransferReceipt:
        now = self.clock()
        if now.tzinfo is None:
            raise ValueError("artifact receiver clock must be timezone-aware")
        now = now.astimezone(timezone.utc)
        if envelope.target_node_id != self.local_node_id:
            raise PermissionError("artifact is addressed to a different node")
        if not isinstance(envelope.controller_id, str) or not envelope.controller_id.strip():
            raise ValueError("controller identity is required")
        if not isinstance(envelope.artifact_id, str) or not _IMAGE_ID.fullmatch(envelope.artifact_id):
            raise ValueError("artifact_id must be an immutable sha256 image ID")
        if not isinstance(envelope.archive_sha256, str) or not _ARCHIVE_SHA256.fullmatch(envelope.archive_sha256):
            raise ValueError("archive_sha256 must be a lowercase SHA-256 digest")
        if (
            not isinstance(envelope.size_bytes, int) or isinstance(envelope.size_bytes, bool)
            or envelope.size_bytes < 1 or envelope.size_bytes > self.max_archive_bytes
            or content_length != envelope.size_bytes
        ):
            raise ValueError("artifact archive size is invalid or exceeds the configured limit")
        if (
            not isinstance(envelope.sequence, int) or isinstance(envelope.sequence, bool)
            or envelope.sequence < 1 or not envelope.nonce or not envelope.message_id
        ):
            raise ValueError("artifact replay metadata is invalid")
        credential = self.credentials.get(envelope.controller_id, envelope.key_id)
        if credential.node_id != envelope.controller_id:
            raise PermissionError("artifact controller credential identity mismatch")
        if credential.revoked:
            raise PermissionError("artifact controller credential is revoked")
        if credential.expires_at:
            expiry = datetime.fromisoformat(credential.expires_at)
            if expiry.tzinfo is None or expiry.astimezone(timezone.utc) <= now:
                raise PermissionError("artifact controller credential is expired")
        if not self.signer.verify(envelope, credential):
            raise PermissionError("artifact transfer signature verification failed")
        try:
            self.replay_guard.accept(
                envelope.controller_id, envelope.nonce,
                expires_at=now + timedelta(seconds=self.max_age_seconds),
                now=now, message_id=envelope.message_id, sequence=envelope.sequence,
            )
        except ValueError as exc:
            raise PermissionError("artifact transfer replay was rejected") from exc

        with self._reservation_lock:
            free_bytes = shutil.disk_usage(self.storage_dir).free
            required_bytes = content_length + self.minimum_free_bytes + self._reserved_bytes
            if free_bytes < required_bytes:
                raise ArtifactTransferError(
                    "insufficient free disk capacity for artifact transfer"
                )
            self._reserved_bytes += content_length
        temporary_path = None
        digest = hashlib.sha256()
        remaining = content_length
        try:
            descriptor, temporary_path = tempfile.mkstemp(
                prefix="aegis-artifact-", suffix=".tar", dir=self.storage_dir,
            )
            with os.fdopen(descriptor, "wb") as output:
                while remaining:
                    chunk = stream.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise ArtifactTransferError("artifact archive stream ended before Content-Length")
                    if not isinstance(chunk, bytes):
                        raise ArtifactTransferError("artifact archive stream returned non-byte data")
                    output.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
                    if shutil.disk_usage(self.storage_dir).free < self.minimum_free_bytes:
                        raise ArtifactTransferError(
                            "artifact transfer reached the configured free-space reserve"
                        )
                output.flush()
                os.fsync(output.fileno())
            if not hmac.compare_digest(digest.hexdigest(), envelope.archive_sha256):
                raise ArtifactTransferError("artifact archive checksum does not match signed metadata")
            imported = self.runtime.load_artifact(
                temporary_path, envelope.artifact_id,
                max_archive_bytes=self.max_archive_bytes,
            )
            if imported != envelope.artifact_id:
                raise ArtifactTransferError("node runtime imported an unexpected OCI image ID")
            return ArtifactTransferReceipt(
                self.local_node_id, envelope.artifact_id, envelope.archive_sha256,
                envelope.size_bytes, True,
            )
        finally:
            if temporary_path is not None:
                try:
                    os.unlink(temporary_path)
                except FileNotFoundError:
                    pass
            with self._reservation_lock:
                self._reserved_bytes = max(0, self._reserved_bytes - content_length)


class NodeArtifactHTTPClient:
    """Stream a signed OCI archive over mutually authenticated HTTPS."""

    def __init__(
        self, base_url: str, *, server_ca: str, client_cert: str,
        client_key: str, credential: AgentCredential,
        sequence_store: Any, timeout_seconds: float = 300.0,
        max_archive_bytes: int = 10 * 1024 * 1024 * 1024,
        signer: ArtifactTransferSigner | None = None,
    ):
        parsed = urlsplit(base_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("artifact transfer requires an HTTPS base URL")
        if (
            not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool)
            or not math.isfinite(timeout_seconds) or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be positive")
        if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
            raise ValueError("artifact base URL must not include a path, query, or fragment")
        if (
            not isinstance(max_archive_bytes, int) or isinstance(max_archive_bytes, bool)
            or max_archive_bytes < 1
        ):
            raise ValueError("max_archive_bytes must be positive")
        if not isinstance(credential, AgentCredential):
            raise TypeError("credential must be an AgentCredential")
        self.parsed = parsed
        self.path = (parsed.path.rstrip("/") + "/v1/artifacts") or "/v1/artifacts"
        self.context = __import__("ssl").create_default_context(cafile=server_ca)
        self.context.minimum_version = __import__("ssl").TLSVersion.TLSv1_2
        self.context.load_cert_chain(client_cert, client_key)
        self.credential = credential
        self.sequence_store = sequence_store
        self.timeout_seconds = timeout_seconds
        self.max_archive_bytes = max_archive_bytes
        self.signer = signer or ArtifactTransferSigner()

    def send(
        self, target_node_id: str, artifact_id: str, archive_path: str,
    ) -> ArtifactTransferReceipt:
        if not isinstance(target_node_id, str) or not target_node_id.strip():
            raise ValueError("target_node_id is required")
        if not isinstance(artifact_id, str) or not _IMAGE_ID.fullmatch(artifact_id):
            raise ValueError("artifact_id must be an immutable sha256 image ID")
        path = Path(archive_path).expanduser()
        if path.is_symlink():
            raise ArtifactTransferError("artifact archive cannot be a symlink")
        try:
            resolved = path.resolve(strict=True)
        except OSError as exc:
            raise ArtifactTransferError("artifact archive does not exist") from exc
        if not resolved.is_file():
            raise ArtifactTransferError("artifact archive must be a regular file")
        size = resolved.stat().st_size
        if size < 1 or size > self.max_archive_bytes:
            raise ArtifactTransferError("artifact archive size exceeds configured limits")
        digest = hashlib.sha256()
        with resolved.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        archive_sha256 = digest.hexdigest()
        envelope = self.signer.sign(
            target_node_id=target_node_id, artifact_id=artifact_id,
            archive_sha256=archive_sha256, size_bytes=size,
            credential=self.credential,
            sequence=self.sequence_store.next(target_node_id),
        )
        headers = {
            "Content-Type": "application/octet-stream",
            "Content-Length": str(size),
            "X-AEGIS-Target-Node": envelope.target_node_id,
            "X-AEGIS-Controller": envelope.controller_id,
            "X-AEGIS-Artifact-ID": envelope.artifact_id,
            "X-AEGIS-Archive-SHA256": envelope.archive_sha256,
            "X-AEGIS-Size": str(envelope.size_bytes),
            "X-AEGIS-Key-ID": envelope.key_id,
            "X-AEGIS-Nonce": envelope.nonce,
            "X-AEGIS-Message-ID": envelope.message_id,
            "X-AEGIS-Sequence": str(envelope.sequence),
            "X-AEGIS-Signature": envelope.signature,
        }
        connection = http.client.HTTPSConnection(
            self.parsed.hostname, self.parsed.port or 443,
            context=self.context, timeout=self.timeout_seconds,
        )
        try:
            connection.putrequest("POST", self.path)
            for key, value in headers.items():
                connection.putheader(key, value)
            connection.endheaders()
            with resolved.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    connection.send(chunk)
            response = connection.getresponse()
            payload = response.read(65536)
            if response.status != 200:
                detail = payload.decode("utf-8", errors="replace")[:1000]
                raise ArtifactTransferError(
                    f"remote node rejected artifact transfer with HTTP {response.status}: {detail}"
                )
            result = json.loads(payload)
            if (
                result.get("accepted") is not True
                or result.get("node_id") != target_node_id
                or result.get("artifact_id") != artifact_id
                or result.get("archive_sha256") != archive_sha256
                or result.get("size_bytes") != size
            ):
                raise ArtifactTransferError("remote node returned an invalid artifact receipt")
            return ArtifactTransferReceipt(
                target_node_id, artifact_id, archive_sha256, size, True,
            )
        except (OSError, http.client.HTTPException) as exc:
            raise ArtifactTransferError(f"artifact transfer failed: {exc}") from exc
        finally:
            connection.close()
