"""Authenticated streaming export of node-local portable volume backups."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import http.client
import json
import math
import os
from pathlib import Path
import re
import secrets
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from .secure_transport import AgentCredential, CredentialProvider


_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class BackupExportRequest:
    node_id: str
    controller_id: str
    backup_id: str
    scope: str
    key_id: str
    nonce: str
    message_id: str
    sequence: int
    issued_at: str
    deadline: str
    signature: str


@dataclass(frozen=True)
class BackupExportReceipt:
    node_id: str
    backup_id: str
    scope: str
    archive_sha256: str
    size_bytes: int
    encryption_key_id: str | None


class BackupTransferError(RuntimeError):
    """A remote backup export failed authentication or integrity verification."""


class BackupExportSigner:
    @staticmethod
    def _request_body(request: BackupExportRequest) -> bytes:
        return json.dumps({
            "schema_version": "1.0",
            "node_id": request.node_id,
            "controller_id": request.controller_id,
            "backup_id": request.backup_id,
            "scope": request.scope,
            "key_id": request.key_id,
            "nonce": request.nonce,
            "message_id": request.message_id,
            "sequence": request.sequence,
            "issued_at": request.issued_at,
            "deadline": request.deadline,
        }, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @staticmethod
    def _response_body(
        *, node_id: str, backup_id: str, scope: str, archive_sha256: str,
        size_bytes: int, encryption_key_id: str | None, key_id: str,
        request_message_id: str,
    ) -> bytes:
        return json.dumps({
            "schema_version": "1.0",
            "node_id": node_id,
            "backup_id": backup_id,
            "scope": scope,
            "archive_sha256": archive_sha256,
            "size_bytes": size_bytes,
            "encryption_key_id": encryption_key_id,
            "key_id": key_id,
            "request_message_id": request_message_id,
        }, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def sign_request(
        self, *, node_id: str, backup_id: str, scope: str,
        credential: AgentCredential, sequence: int,
    ) -> BackupExportRequest:
        issued_at = datetime.now(timezone.utc)
        request = BackupExportRequest(
            node_id=node_id, controller_id=credential.node_id,
            backup_id=backup_id, scope=scope, key_id=credential.key_id,
            nonce=secrets.token_urlsafe(24), message_id=secrets.token_urlsafe(24),
            sequence=sequence, issued_at=issued_at.isoformat(),
            deadline=(issued_at + __import__("datetime").timedelta(seconds=30)).isoformat(),
            signature="",
        )
        signature = hmac.new(
            credential.secret, self._request_body(request), hashlib.sha256
        ).hexdigest()
        return BackupExportRequest(
            request.node_id, request.controller_id, request.backup_id,
            request.scope, request.key_id, request.nonce, request.message_id,
            request.sequence, request.issued_at, request.deadline, signature,
        )

    def verify_request(
        self, request: BackupExportRequest, credential: AgentCredential,
    ) -> bool:
        expected = hmac.new(
            credential.secret, self._request_body(request), hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(expected, request.signature)

    def sign_response(
        self, *, node_id: str, backup_id: str, scope: str,
        archive_sha256: str, size_bytes: int,
        encryption_key_id: str | None, request_message_id: str,
        credential: AgentCredential,
    ) -> str:
        body = self._response_body(
            node_id=node_id, backup_id=backup_id, scope=scope,
            archive_sha256=archive_sha256, size_bytes=size_bytes,
            encryption_key_id=encryption_key_id, key_id=credential.key_id,
            request_message_id=request_message_id,
        )
        return hmac.new(credential.secret, body, hashlib.sha256).hexdigest()

    def verify_response(
        self, *, node_id: str, backup_id: str, scope: str,
        archive_sha256: str, size_bytes: int,
        encryption_key_id: str | None, request_message_id: str,
        key_id: str, signature: str, credential: AgentCredential,
    ) -> bool:
        body = self._response_body(
            node_id=node_id, backup_id=backup_id, scope=scope,
            archive_sha256=archive_sha256, size_bytes=size_bytes,
            encryption_key_id=encryption_key_id, key_id=key_id,
            request_message_id=request_message_id,
        )
        expected = hmac.new(credential.secret, body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature)


class NodeBackupHTTPClient:
    """Fetch a signed backup archive over mutually authenticated HTTPS."""

    def __init__(
        self, base_url: str, *, server_ca: str, client_cert: str,
        client_key: str, controller_credential: AgentCredential,
        node_credentials: CredentialProvider, sequence_store: Any,
        timeout_seconds: float = 300.0,
        max_backup_bytes: int = 1024 * 1024 * 1024 * 1024,
        signer: BackupExportSigner | None = None,
    ):
        import ssl

        parsed = urlsplit(base_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("backup export requires an HTTPS base URL")
        if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
            raise ValueError("backup export base URL must not include a path or query")
        if (
            not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool)
            or not math.isfinite(timeout_seconds) or timeout_seconds <= 0
            or not isinstance(max_backup_bytes, int) or isinstance(max_backup_bytes, bool)
            or max_backup_bytes < 1
        ):
            raise ValueError("backup export limits must be positive")
        if not isinstance(controller_credential, AgentCredential):
            raise TypeError("controller_credential must be an AgentCredential")
        self.parsed = parsed
        self.context = ssl.create_default_context(cafile=server_ca)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(client_cert, client_key)
        self.controller_credential = controller_credential
        self.node_credentials = node_credentials
        self.sequence_store = sequence_store
        self.timeout_seconds = float(timeout_seconds)
        self.max_backup_bytes = max_backup_bytes
        self.signer = signer or BackupExportSigner()

    def fetch(
        self, node_id: str, backup_id: str, scope: str, destination: str | Path,
    ) -> BackupExportReceipt:
        for value, label in ((node_id, "node_id"), (backup_id, "backup_id"), (scope, "scope")):
            if not isinstance(value, str) or not value.strip() or len(value) > 256:
                raise ValueError(f"{label} must be a bounded non-empty string")
        if not _IDENTIFIER.fullmatch(backup_id):
            raise ValueError("backup_id is invalid")
        now = datetime.now(timezone.utc)
        if (
            self.controller_credential.revoked
            or (self.controller_credential.expires_at and (
                datetime.fromisoformat(self.controller_credential.expires_at).tzinfo is None
                or datetime.fromisoformat(self.controller_credential.expires_at).astimezone(timezone.utc) <= now
            ))
        ):
            raise BackupTransferError("controller backup-export credential is invalid or expired")
        request = self.signer.sign_request(
            node_id=node_id, backup_id=backup_id, scope=scope,
            credential=self.controller_credential,
            sequence=self.sequence_store.next(node_id),
        )
        path = f"/v1/backups/{quote(backup_id, safe='')}?{urlencode({'scope': scope})}"
        headers = {
            "X-AEGIS-Controller": request.controller_id,
            "X-AEGIS-Key-ID": request.key_id,
            "X-AEGIS-Nonce": request.nonce,
            "X-AEGIS-Message-ID": request.message_id,
            "X-AEGIS-Sequence": str(request.sequence),
            "X-AEGIS-Issued-At": request.issued_at,
            "X-AEGIS-Deadline": request.deadline,
            "X-AEGIS-Signature": request.signature,
        }
        connection = http.client.HTTPSConnection(
            self.parsed.hostname, self.parsed.port or 443,
            context=self.context, timeout=self.timeout_seconds,
        )
        destination = Path(destination)
        if destination.exists() or destination.is_symlink():
            raise BackupTransferError("backup export destination already exists")
        descriptor = None
        created_destination = False
        try:
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            if response.status != 200:
                detail = response.read(4096).decode("utf-8", errors="replace")[:1000]
                raise BackupTransferError(
                    f"remote node rejected backup export with HTTP {response.status}: {detail}"
                )
            response_node = response.getheader("X-AEGIS-Node-ID", "")
            response_backup = response.getheader("X-AEGIS-Backup-ID", "")
            response_scope = response.getheader("X-AEGIS-Scope", "")
            digest = response.getheader("X-AEGIS-SHA256", "")
            key_id = response.getheader("X-AEGIS-Key-ID", "")
            signature = response.getheader("X-AEGIS-Signature", "")
            request_message_id = response.getheader("X-AEGIS-Request-Message-ID", "")
            encryption_key_id = response.getheader("X-AEGIS-Encryption-Key-ID") or None
            try:
                size = int(response.getheader("Content-Length", "0"))
            except ValueError as exc:
                raise BackupTransferError("remote backup size header is invalid") from exc
            if (
                response_node != node_id or response_backup != backup_id
                or response_scope != scope or not _DIGEST.fullmatch(digest)
                or size < 1 or size > self.max_backup_bytes
                or request_message_id != request.message_id
                or not key_id or not signature
            ):
                raise BackupTransferError("remote backup response metadata is invalid")
            try:
                node_credential = self.node_credentials.get(node_id, key_id)
            except KeyError as exc:
                raise BackupTransferError("remote node signing credential is unavailable") from exc
            now = datetime.now(timezone.utc)
            if (
                node_credential.node_id != node_id or node_credential.revoked
                or (node_credential.expires_at and (
                    datetime.fromisoformat(node_credential.expires_at).tzinfo is None
                    or datetime.fromisoformat(node_credential.expires_at).astimezone(timezone.utc) <= now
                ))
            ):
                raise BackupTransferError("remote node signing credential is invalid or expired")
            if not self.signer.verify_response(
                node_id=node_id, backup_id=backup_id, scope=scope,
                archive_sha256=digest, size_bytes=size,
                encryption_key_id=encryption_key_id,
                request_message_id=request.message_id,
                key_id=key_id, signature=signature, credential=node_credential,
            ):
                raise BackupTransferError("remote backup response signature is invalid")
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created_destination = True
            hasher = hashlib.sha256()
            remaining = size
            with os.fdopen(descriptor, "wb") as output:
                descriptor = None
                while remaining:
                    chunk = response.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise BackupTransferError("remote backup stream ended before Content-Length")
                    output.write(chunk)
                    hasher.update(chunk)
                    remaining -= len(chunk)
                output.flush()
                os.fsync(output.fileno())
            if not hmac.compare_digest(hasher.hexdigest(), digest):
                raise BackupTransferError("remote backup checksum does not match signed metadata")
            return BackupExportReceipt(
                node_id, backup_id, scope, digest, size, encryption_key_id
            )
        except Exception:
            if created_destination:
                destination.unlink(missing_ok=True)
            raise
        finally:
            if descriptor is not None:
                os.close(descriptor)
            connection.close()
