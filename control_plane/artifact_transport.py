"""Mutually authenticated HTTPS transfer for content-addressed OCI bundles."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import ipaddress
import os
from pathlib import Path
import socket
import ssl
import tempfile
from typing import Callable, Mapping, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlsplit
from urllib.request import Request, urlopen

from .artifacts import (
    ArtifactError, ArtifactManifest, ArtifactNotFoundError, ArtifactStore,
)


class ArtifactTransportError(ArtifactError):
    pass


class ArtifactHTTPServer:
    """Serve bundles only to clients accepted by a certificate authorizer."""

    def __init__(
        self,
        store: ArtifactStore,
        *,
        host: str,
        port: int,
        server_cert: str,
        server_key: str,
        client_ca: str,
        authorize_client: Callable[[bytes, str], bool],
        max_header_bytes: int = 16 * 1024,
    ):
        if not callable(authorize_client):
            raise ValueError("authorize_client must be callable")
        if not isinstance(max_header_bytes, int) or max_header_bytes < 1024:
            raise ValueError("max_header_bytes must be at least 1024")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_cert_chain(server_cert, server_key)
        context.load_verify_locations(cafile=client_ca)
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def setup(self):
                super().setup()
                self.connection.settimeout(10.0)

            def log_message(self, fmt, *args):
                return

            def _error(self, status: int, message: str):
                body = message.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                path = unquote(urlsplit(self.path).path)
                prefix = "/v1/artifacts/"
                if not path.startswith(prefix):
                    self._error(404, "not found")
                    return
                digest = path[len(prefix):]
                if "/" in digest or not ArtifactStore.DIGEST.fullmatch(digest):
                    self._error(400, "invalid artifact digest")
                    return
                certificate = self.connection.getpeercert(binary_form=True)
                if not certificate or not outer.authorize_client(certificate, digest):
                    self._error(403, "artifact access denied")
                    return
                try:
                    artifact_path, size = outer.store.get_bundle(digest)
                except ArtifactNotFoundError:
                    self._error(404, "artifact not found")
                    return
                except ArtifactError:
                    self._error(500, "artifact integrity verification failed")
                    return
                self.send_response(200)
                self.send_header("Content-Type", ArtifactManifest.MEDIA_TYPE)
                self.send_header("Content-Length", str(size))
                self.send_header("X-Artifact-Digest", digest)
                self.send_header("Cache-Control", "private, no-store")
                self.end_headers()
                try:
                    with artifact_path.open("rb") as handle:
                        while True:
                            chunk = handle.read(1024 * 1024)
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                except (BrokenPipeError, ConnectionResetError, socket.timeout):
                    return

            def do_POST(self):
                self._error(405, "method not allowed")

            def do_PUT(self):
                self._error(405, "method not allowed")

            def do_DELETE(self):
                self._error(405, "method not allowed")

        self.store = store
        self.authorize_client = authorize_client
        self.server = ThreadingHTTPServer((host, port), Handler)
        self.server.daemon_threads = False
        self.server.block_on_close = True
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)

    @property
    def address(self) -> tuple[str, int]:
        host, port = self.server.server_address[:2]
        return str(host), int(port)

    def serve_forever(self, poll_interval: float = 0.5):
        self.server.serve_forever(poll_interval=poll_interval)

    def shutdown(self):
        self.server.shutdown()

    def server_close(self):
        self.server.server_close()


class ArtifactHTTPClient:
    """Download and verify an artifact over HTTPS with a client certificate."""

    def __init__(
        self,
        base_url: str,
        *,
        server_ca: str,
        client_cert: str,
        client_key: str,
        timeout_seconds: float = 120.0,
        opener=urlopen,
    ):
        parsed = urlsplit(base_url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("artifact transport requires an absolute HTTPS URL without credentials")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.opener = opener
        self.context = ssl.create_default_context(cafile=server_ca)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(client_cert, client_key)

    def fetch(self, manifest: ArtifactManifest | Mapping[str, object], destination_dir: str) -> Path:
        value = manifest if isinstance(manifest, ArtifactManifest) else ArtifactManifest.from_dict(manifest)
        destination = Path(destination_dir).expanduser().resolve()
        destination.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(destination, 0o700)
        except OSError:
            pass
        final_path = destination / (value.bundle_digest.split(":", 1)[1] + ".tar")
        if final_path.exists() and not final_path.is_symlink():
            digest, size = ArtifactStore._hash_file(final_path)
            if digest == value.bundle_digest and size == value.size_bytes:
                return final_path
        descriptor, temporary = tempfile.mkstemp(prefix="aegis-download-", dir=destination)
        digest = hashlib.sha256()
        received = 0
        try:
            os.fchmod(descriptor, 0o600) if hasattr(os, "fchmod") else None
            request = Request(
                self.base_url + "/v1/artifacts/" + quote(value.bundle_digest, safe=""),
                headers={"Accept": ArtifactManifest.MEDIA_TYPE},
                method="GET",
            )
            with os.fdopen(descriptor, "wb") as output:
                with self.opener(
                    request, context=self.context, timeout=self.timeout_seconds
                ) as response:
                    if response.headers.get("Content-Type", "").split(";", 1)[0].strip() != ArtifactManifest.MEDIA_TYPE:
                        raise ArtifactTransportError("artifact server returned an unexpected media type")
                    if response.headers.get("X-Artifact-Digest") != value.bundle_digest:
                        raise ArtifactTransportError("artifact server returned a different digest")
                    length = response.headers.get("Content-Length")
                    if length is None or not length.isdigit() or int(length) != value.size_bytes:
                        raise ArtifactTransportError("artifact server returned an unexpected size")
                    while True:
                        chunk = response.read(1024 * 1024)
                        if not chunk:
                            break
                        received += len(chunk)
                        if received > value.size_bytes:
                            raise ArtifactTransportError("artifact response exceeded the declared size")
                        digest.update(chunk)
                        output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
            actual_digest = "sha256:" + digest.hexdigest()
            if received != value.size_bytes or actual_digest != value.bundle_digest:
                raise ArtifactTransportError("downloaded artifact failed digest or size verification")
            os.replace(temporary, final_path)
            return final_path
        except HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:500]
            raise ArtifactTransportError(f"artifact server returned HTTP {exc.code}: {detail}") from exc
        except (URLError, TimeoutError, socket.timeout, ssl.SSLError) as exc:
            raise ArtifactTransportError(f"artifact download failed: {exc}") from exc
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
