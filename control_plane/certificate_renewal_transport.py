"""mTLS-authenticated transport for automatic AEGIS node certificate renewal."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import re
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID
from cryptography.x509 import SubjectAlternativeName, UniformResourceIdentifier

from .pki import NodeEnrollmentService, NodeCertificateAuthority, PKIError


_NODE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_MAX_CSR_BYTES = 64 * 1024


class CertificateRenewalTransportError(RuntimeError):
    """A node certificate renewal transport operation failed."""

    def __init__(self, message: str, *, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class CertificateRenewalResult:
    node_id: str
    certificate_pem: bytes
    ca_certificate_pem: bytes


class NodeCertificateRenewalHTTPServer:
    """mTLS endpoint; the authenticated TLS peer is the renewal credential.

    The server never accepts an old certificate in the JSON body. It obtains
    the peer certificate from the TLS socket and passes that exact certificate
    to NodeEnrollmentService.renew_authenticated_certificate.
    """

    def __init__(
        self,
        enrollment: NodeEnrollmentService,
        *,
        host: str,
        port: int,
        server_cert: str,
        server_key: str,
        server_key_password: Any = None,
        on_certificate_renewed: Optional[Callable[[str], None]] = None,
        max_body_bytes: int = 128 * 1024,
    ):
        if not isinstance(enrollment, NodeEnrollmentService):
            raise TypeError("enrollment must be a NodeEnrollmentService")
        if not isinstance(host, str) or not host.strip():
            raise ValueError("renewal listener host is required")
        if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
            raise ValueError("renewal listener port must be between 0 and 65535")
        if not isinstance(server_cert, str) or not server_cert.strip():
            raise ValueError("renewal TLS certificate is required")
        if not isinstance(server_key, str) or not server_key.strip():
            raise ValueError("renewal TLS key is required")
        if not isinstance(max_body_bytes, int) or isinstance(max_body_bytes, bool) or not _MAX_CSR_BYTES < max_body_bytes <= 1024 * 1024:
            raise ValueError("max_body_bytes must be between 64 KiB and 1 MiB")

        if on_certificate_renewed is not None and not callable(on_certificate_renewed):
            raise ValueError("on_certificate_renewed must be callable")
        self.enrollment = enrollment
        self.server_cert = server_cert
        self.server_key = server_key
        self.server_key_password = server_key_password
        self.on_certificate_renewed = on_certificate_renewed
        self.crl_reload_pending = False
        self.last_crl_reload_error = None
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(server_cert, server_key, password=server_key_password)
        authority = enrollment.authority
        context.load_verify_locations(cafile=str(authority.cert_path))
        # Require certificate revocation checking at the TLS boundary. The
        # application also revalidates the peer against the live CA database,
        # so a CRL update after listener startup cannot authorize a revoked peer.
        context.load_verify_locations(cafile=str(authority.crl_path))
        if hasattr(ssl, "VERIFY_CRL_CHECK_LEAF"):
            context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
        context.verify_mode = ssl.CERT_REQUIRED
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                parsed = urlsplit(self.path)
                parts = parsed.path.split("/")
                if parsed.query or parsed.fragment or len(parts) != 4 or parts[1] != "v1" or parts[2] != "renewals":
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
                    self._json(413 if length > outer.max_body_bytes else 400, {"error": "request body size is invalid"})
                    return
                try:
                    body = json.loads(self.rfile.read(length))
                    if not isinstance(body, dict) or not set(body).issubset({"csr_pem", "valid_days"}) or "csr_pem" not in body:
                        raise ValueError("request must contain csr_pem and optional valid_days only")
                    valid_days = body.get("valid_days", 30)
                    if not isinstance(valid_days, int) or isinstance(valid_days, bool) or not 1 <= valid_days <= 90:
                        raise ValueError("valid_days must be between 1 and 90")
                    csr_text = body["csr_pem"]
                    if not isinstance(csr_text, str) or not csr_text or len(csr_text.encode("utf-8")) > _MAX_CSR_BYTES:
                        raise ValueError("CSR is invalid")
                    peer_der = self.connection.getpeercert(binary_form=True)
                    if not peer_der:
                        raise PermissionError("mTLS peer certificate is missing")
                    peer_cert = x509.load_der_x509_certificate(peer_der)
                    peer_pem = peer_cert.public_bytes(serialization.Encoding.PEM)
                    replacement = outer.enrollment.renew_authenticated_certificate(
                        node_id, csr_text.encode("ascii"), peer_pem,
                        valid_days=valid_days,
                    )
                    if outer.on_certificate_renewed is not None:
                        try:
                            outer.on_certificate_renewed(node_id)
                            outer.crl_reload_pending = False
                            outer.last_crl_reload_error = None
                        except Exception as reload_error:
                            # Renewal is already committed and the old serial
                            # is revoked. Keep the new certificate response
                            # successful; the gateway retries CRL reload.
                            outer.crl_reload_pending = True
                            outer.last_crl_reload_error = (
                                f"{type(reload_error).__name__}: {reload_error}"
                            )[:500]
                    self._json(200, {
                        "node_id": node_id,
                        "certificate_pem": replacement.decode("ascii"),
                        "ca_certificate_pem": outer.enrollment.authority.certificate_pem.decode("ascii"),
                        "crl_reload_pending": outer.crl_reload_pending,
                    })
                except PermissionError:
                    self._json(403, {"error": "node certificate renewal was rejected"})
                except (ValueError, UnicodeError, TypeError, KeyError, PKIError):
                    self._json(400, {"error": "node certificate renewal request is invalid"})
                except Exception:
                    self._json(500, {"error": "node certificate renewal service failed"})

            def _json(self, status: int, value: dict[str, Any]):
                encoded = json.dumps(value, sort_keys=True).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, format, *args):
                return

        self.max_body_bytes = max_body_bytes
        self.server = ThreadingHTTPServer((host, port), Handler)
        self.server.daemon_threads = False
        self.server.block_on_close = True
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self._tls_context = context

    def reload_tls_credentials(
        self, *, server_cert: Optional[str] = None,
        server_key: Optional[str] = None, server_key_password: Any = None,
    ) -> None:
        if server_cert is not None:
            self.server_cert = server_cert
        if server_key is not None:
            self.server_key = server_key
        if server_key_password is not None:
            self.server_key_password = server_key_password
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(
            self.server_cert, self.server_key, password=self.server_key_password
        )
        authority = self.enrollment.authority
        context.load_verify_locations(cafile=str(authority.cert_path))
        context.load_verify_locations(cafile=str(authority.crl_path))
        if hasattr(ssl, "VERIFY_CRL_CHECK_LEAF"):
            context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
        context.verify_mode = ssl.CERT_REQUIRED
        self.server.socket.context = context
        self._tls_context = context
        self.crl_reload_pending = False
        self.last_crl_reload_error = None

    @property
    def address(self):
        return self.server.server_address

    def serve_forever(self):
        self.server.serve_forever()

    def shutdown(self):
        self.server.shutdown()
        self.server.server_close()


class NodeCertificateRenewalHTTPClient:
    """Renew over mTLS using the node's currently installed certificate."""

    def __init__(
        self,
        base_url: str,
        *,
        server_ca: str,
        client_cert: str,
        client_key: str,
        client_key_password: str | bytes | None = None,
        timeout_seconds: float = 10.0,
    ):
        if not isinstance(base_url, str) or not base_url.startswith("https://"):
            raise ValueError("certificate renewal requires an HTTPS endpoint")
        for value, label in ((server_ca, "server_ca"), (client_cert, "client_cert"), (client_key, "client_key")):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{label} is required")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.base_url = base_url.rstrip("/")
        self.context = ssl.create_default_context(cafile=server_ca)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(client_cert, client_key, password=client_key_password)
        self.timeout_seconds = float(timeout_seconds)
        self.ca_certificate_pem = Path(server_ca).read_bytes()
        self.server_ca_certificate = x509.load_pem_x509_certificate(
            self.ca_certificate_pem
        )

    def renew(self, node_id: str, csr_pem: bytes, *, valid_days: int = 30) -> CertificateRenewalResult:
        if not isinstance(node_id, str) or not _NODE_ID.fullmatch(node_id):
            raise ValueError("node_id is invalid")
        if not isinstance(csr_pem, bytes) or not csr_pem or len(csr_pem) > _MAX_CSR_BYTES:
            raise ValueError("CSR must be non-empty PEM bytes no larger than 64 KiB")
        if not isinstance(valid_days, int) or isinstance(valid_days, bool) or not 1 <= valid_days <= 90:
            raise ValueError("valid_days must be between 1 and 90")
        try:
            csr_text = csr_pem.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError("CSR must be ASCII PEM") from exc
        body = json.dumps({"csr_pem": csr_text, "valid_days": valid_days}, sort_keys=True).encode("utf-8")
        request = Request(
            self.base_url + "/v1/renewals/" + quote(node_id, safe=""),
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, context=self.context, timeout=self.timeout_seconds) as response:
                result = json.loads(response.read())
        except HTTPError as exc:
            raise CertificateRenewalTransportError(
                f"certificate renewal endpoint returned HTTP {exc.code}",
                status_code=exc.code,
            ) from exc
        except (URLError, TimeoutError, socket.timeout, ssl.SSLError) as exc:
            raise CertificateRenewalTransportError(
                f"certificate renewal transport failed: {exc}"
            ) from exc
        if not isinstance(result, dict) or result.get("node_id") != node_id or not isinstance(result.get("certificate_pem"), str) or not isinstance(result.get("ca_certificate_pem"), str):
            raise CertificateRenewalTransportError("certificate renewal endpoint returned an invalid response")
        try:
            cert = x509.load_pem_x509_certificate(result["certificate_pem"].encode("ascii"))
            ca = x509.load_pem_x509_certificate(result["ca_certificate_pem"].encode("ascii"))
            csr = x509.load_pem_x509_csr(csr_pem)
            uris = cert.extensions.get_extension_for_class(SubjectAlternativeName).value.get_values_for_type(UniformResourceIdentifier)
            common_names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        except (ValueError, x509.ExtensionNotFound, UnicodeError) as exc:
            raise CertificateRenewalTransportError("renewal endpoint returned an invalid certificate") from exc
        expected_uri = NodeCertificateAuthority.identity_uri("node", node_id)
        now = datetime.now(timezone.utc)
        not_before = getattr(
            cert, "not_valid_before_utc",
            cert.not_valid_before.replace(tzinfo=timezone.utc),
        )
        not_after = getattr(
            cert, "not_valid_after_utc",
            cert.not_valid_after.replace(tzinfo=timezone.utc),
        )
        if (
            not_before > now
            or not_after < now
            or ca.fingerprint(hashes.SHA256())
            != self.server_ca_certificate.fingerprint(hashes.SHA256())
            or cert.issuer != ca.subject
            or uris != [expected_uri]
            or len(common_names) != 1
            or common_names[0].value != node_id
            or cert.public_key().public_numbers() != csr.public_key().public_numbers()
        ):
            raise CertificateRenewalTransportError(
                "renewal certificate identity or public key does not match the request"
            )
        try:
            ca.public_key().verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                ec.ECDSA(cert.signature_hash_algorithm),
            )
        except Exception as exc:
            raise CertificateRenewalTransportError(
                "renewal certificate signature is not trusted by the configured CA"
            ) from exc
        return CertificateRenewalResult(
            node_id=node_id,
            certificate_pem=result["certificate_pem"].encode("ascii"),
            ca_certificate_pem=result["ca_certificate_pem"].encode("ascii"),
        )
