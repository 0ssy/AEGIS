"""Bootstrap-token-authenticated HTTPS transport for node certificate enrollment."""
from __future__ import annotations

from dataclasses import dataclass
import json
import re
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

from .pki import NodeEnrollmentService, PKIError


_NODE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_MAX_CSR_BYTES = 64 * 1024


class NodeEnrollmentError(RuntimeError):
    """A node certificate enrollment request failed."""

    def __init__(self, message: str, *, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class NodeEnrollmentResult:
    node_id: str
    certificate_pem: bytes
    ca_certificate_pem: bytes


class NodeEnrollmentHTTPServer:
    """HTTPS CSR endpoint authenticated by a short-lived one-time bootstrap token.

    The endpoint does not require a client certificate because the node is
    enrolling its first certificate. The bootstrap token is the one-time
    enrollment credential; the CSR private key is generated and retained by
    the node and is never sent to this server.
    """

    def __init__(
        self,
        enrollment: NodeEnrollmentService,
        *,
        host: str,
        port: int,
        server_cert: str,
        server_key: str,
        max_body_bytes: int = 128 * 1024,
    ):
        if not isinstance(enrollment, NodeEnrollmentService):
            raise TypeError("enrollment must be a NodeEnrollmentService")
        if not isinstance(host, str) or not host.strip():
            raise ValueError("enrollment listener host is required")
        if (
            not isinstance(port, int) or isinstance(port, bool)
            or not 0 <= port <= 65535
        ):
            raise ValueError("enrollment listener port must be between 0 and 65535")
        if (
            not isinstance(server_cert, str) or not server_cert.strip()
            or not isinstance(server_key, str) or not server_key.strip()
        ):
            raise ValueError("enrollment TLS certificate and key are required")
        if (
            not isinstance(max_body_bytes, int) or isinstance(max_body_bytes, bool)
            or not _MAX_CSR_BYTES < max_body_bytes <= 1024 * 1024
        ):
            raise ValueError("max_body_bytes must be between 64 KiB and 1 MiB")

        self.enrollment = enrollment
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(server_cert, server_key)
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                parsed = urlsplit(self.path)
                parts = parsed.path.split("/")
                if (
                    parsed.query or parsed.fragment or len(parts) != 4
                    or parts[1] != "v1" or parts[2] != "enrollments"
                ):
                    self._json(404, {"error": "not found"})
                    return
                node_id = parts[3]
                if not _NODE_ID.fullmatch(node_id):
                    self._json(404, {"error": "not found"})
                    return
                if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
                    self._json(415, {"error": "content type must be application/json"})
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._json(400, {"error": "invalid content length"})
                    return
                if length < 1 or length > outer.max_body_bytes:
                    self._json(413 if length > outer.max_body_bytes else 400,
                               {"error": "request body size is invalid"})
                    return
                try:
                    raw = self.rfile.read(length)
                    body = json.loads(raw)
                    if not isinstance(body, dict) or set(body) != {"token", "csr_pem"}:
                        raise ValueError("request must contain token and csr_pem only")
                    token = body["token"]
                    csr_pem = body["csr_pem"]
                    if (
                        not isinstance(token, str) or not token or len(token) > 256
                        or not isinstance(csr_pem, str) or not csr_pem
                        or len(csr_pem.encode("utf-8")) > _MAX_CSR_BYTES
                    ):
                        raise ValueError("token or CSR is invalid")
                    certificate = outer.enrollment.enroll(
                        node_id, token, csr_pem.encode("ascii")
                    )
                    ca_certificate = outer.enrollment.authority.certificate_pem
                    self._json(201, {
                        "node_id": node_id,
                        "certificate_pem": certificate.decode("ascii"),
                        "ca_certificate_pem": ca_certificate.decode("ascii"),
                    })
                except PermissionError:
                    self._json(403, {"error": "node enrollment was rejected"})
                except (ValueError, UnicodeError, TypeError, KeyError, PKIError):
                    self._json(400, {"error": "node enrollment request is invalid"})
                except Exception:
                    self._json(500, {"error": "node enrollment service failed"})

            def _json(self, status: int, value: dict[str, Any]):
                encoded = json.dumps(value, sort_keys=True).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, format, *args):
                # Never log bootstrap tokens, CSRs, or request bodies.
                return

        self.max_body_bytes = max_body_bytes
        self.server = ThreadingHTTPServer((host, port), Handler)
        self.server.daemon_threads = False
        self.server.block_on_close = True
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)

    @property
    def address(self):
        return self.server.server_address

    def serve_forever(self):
        self.server.serve_forever()

    def shutdown(self):
        self.server.shutdown()
        self.server.server_close()


class NodeEnrollmentHTTPClient:
    """Submit a locally generated CSR over HTTPS and validate the response."""

    def __init__(
        self,
        base_url: str,
        *,
        server_ca: str,
        timeout_seconds: float = 10.0,
    ):
        if not isinstance(base_url, str) or not base_url.startswith("https://"):
            raise ValueError("node enrollment requires an HTTPS endpoint")
        if not isinstance(server_ca, str) or not server_ca.strip():
            raise ValueError("server_ca is required")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be positive")
        self.base_url = base_url.rstrip("/")
        self.context = ssl.create_default_context(cafile=server_ca)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.timeout_seconds = float(timeout_seconds)

    def enroll(self, node_id: str, token: str, csr_pem: bytes) -> NodeEnrollmentResult:
        if not isinstance(node_id, str) or not _NODE_ID.fullmatch(node_id):
            raise ValueError("node_id is invalid")
        if not isinstance(token, str) or not token or len(token) > 256:
            raise ValueError("bootstrap token is invalid")
        if (
            not isinstance(csr_pem, bytes) or not csr_pem
            or len(csr_pem) > _MAX_CSR_BYTES
        ):
            raise ValueError("CSR must be non-empty PEM bytes no larger than 64 KiB")
        try:
            csr_text = csr_pem.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError("CSR must be ASCII PEM") from exc
        body = json.dumps(
            {"token": token, "csr_pem": csr_text},
            sort_keys=True,
        ).encode("utf-8")
        request = Request(
            self.base_url + "/v1/enrollments/" + quote(node_id, safe=""),
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(
                request, context=self.context, timeout=self.timeout_seconds
            ) as response:
                result = json.loads(response.read())
        except HTTPError as exc:
            raise NodeEnrollmentError(
                f"node enrollment endpoint returned HTTP {exc.code}",
                status_code=exc.code,
            ) from exc
        except (URLError, TimeoutError, socket.timeout, ssl.SSLError) as exc:
            raise NodeEnrollmentError(f"node enrollment transport failed: {exc}") from exc
        if (
            not isinstance(result, dict)
            or result.get("node_id") != node_id
            or not isinstance(result.get("certificate_pem"), str)
            or not isinstance(result.get("ca_certificate_pem"), str)
        ):
            raise NodeEnrollmentError("node enrollment endpoint returned an invalid response")
        return NodeEnrollmentResult(
            node_id=node_id,
            certificate_pem=result["certificate_pem"].encode("ascii"),
            ca_certificate_pem=result["ca_certificate_pem"].encode("ascii"),
        )
