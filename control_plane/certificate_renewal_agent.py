"""Node-side expiry-aware certificate renewal and atomic identity installation."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from enum import Enum
import os
import subprocess
from pathlib import Path
import re
import random
import secrets
import shutil
import threading
from typing import Callable, Optional

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import SubjectAlternativeName, UniformResourceIdentifier
from cryptography.x509.oid import NameOID

from .certificate_renewal_transport import NodeCertificateRenewalHTTPClient
from .pki import NodeCertificateAuthority, generate_identity_csr
from .file_security import secure_private_path, FileSecurityError


class RenewalAgentError(RuntimeError):
    """Node certificate renewal or installation failed."""


class RenewalAgentStatus(str, Enum):
    NOT_DUE = "NOT_DUE"
    RENEWED = "RENEWED"


class NodeCertificateRenewalAgent:
    """Renew an expiring node identity and atomically switch its key/cert pair.

    Identity files live in immutable generation directories. POSIX uses a
    symlink named current; Windows uses an atomically replaced regular pointer
    file. Both publish the certificate and private key as one generation.
    """

    def __init__(
        self, *, node_id: str, identity_dir: str, renewal_url: str,
        server_ca: str, key_passphrase: bytes, renew_before_days: int = 10,
        valid_days: int = 30, client_factory: Callable = NodeCertificateRenewalHTTPClient,
        on_identity_rotated: Optional[Callable[[str, str], None]] = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        jitter: Callable[[float], float] = lambda delay: random.uniform(delay * .8, delay * 1.2),
    ):
        if not isinstance(node_id, str) or not node_id.strip():
            raise ValueError("node_id is required")
        if not isinstance(identity_dir, str) or not identity_dir.strip():
            raise ValueError("identity_dir is required")
        if not isinstance(renewal_url, str) or not renewal_url.startswith("https://"):
            raise ValueError("renewal_url must use HTTPS")
        if not isinstance(server_ca, str) or not server_ca.strip():
            raise ValueError("server_ca is required")
        if not isinstance(key_passphrase, bytes) or len(key_passphrase) < 16:
            raise ValueError("key_passphrase must contain at least 16 bytes")
        if not isinstance(renew_before_days, int) or isinstance(renew_before_days, bool) or renew_before_days < 1:
            raise ValueError("renew_before_days must be a positive integer")
        if not isinstance(valid_days, int) or isinstance(valid_days, bool) or not 1 <= valid_days <= 90:
            raise ValueError("valid_days must be between 1 and 90")
        if not callable(client_factory) or not callable(clock) or not callable(jitter):
            raise ValueError("client_factory, clock, and jitter must be callable")
        if on_identity_rotated is not None and not callable(on_identity_rotated):
            raise ValueError("on_identity_rotated must be callable")
        self.node_id = node_id
        self.identity_dir = Path(identity_dir).expanduser().resolve()
        self.generations_dir = self.identity_dir / "generations"
        self.current_link = self.identity_dir / "current"
        self.reload_marker = self.identity_dir / "reload-required"
        self.renewal_url = renewal_url
        self.server_ca = str(Path(server_ca).expanduser().resolve(strict=True))
        self.key_passphrase = key_passphrase
        self.renew_before = timedelta(days=renew_before_days)
        self.valid_days = valid_days
        self.client_factory = client_factory
        self.on_identity_rotated = on_identity_rotated
        self.clock = clock
        self.jitter = jitter
        self._lock = threading.Lock()
        self._validate_layout()

    @classmethod
    def install_initial_identity(cls, identity_dir: str, certificate_pem: bytes, encrypted_private_key_pem: bytes) -> Path:
        root = Path(identity_dir).expanduser().resolve()
        if not isinstance(certificate_pem, bytes) or not certificate_pem:
            raise ValueError("certificate_pem is required")
        if not isinstance(encrypted_private_key_pem, bytes) or b"ENCRYPTED" not in encrypted_private_key_pem:
            raise ValueError("encrypted private key PEM is required")
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "nt":
            cls._secure_identity_path(root, directory=True)
        else:
            os.chmod(root, 0o700)

        generations = root / "generations"
        generations.mkdir(mode=0o700, exist_ok=True)
        if os.name == "nt":
            cls._secure_identity_path(generations, directory=True)
        current = root / "current"
        if current.exists() or current.is_symlink():
            raise FileExistsError("identity current generation already exists")
        generation = generations / ("generation-" + secrets.token_hex(12))
        generation.mkdir(mode=0o700)
        if os.name == "nt":
            cls._secure_identity_path(generation, directory=True)
        try:
            cls._write_file(generation / "cert.pem", certificate_pem)
            cls._write_file(generation / "key.pem", encrypted_private_key_pem)
            cls._fsync_dir(generation)
            cls._publish_generation(root, generation)
            cls._fsync_dir(root)
        except Exception:
            shutil.rmtree(generation, ignore_errors=True)
            raise
        return current

    def _active_generation(self) -> Path:
        try:
            if os.name == "nt":
                if self.current_link.is_symlink() or not self.current_link.is_file():
                    raise RenewalAgentError(
                        "Windows identity current must be a regular generation pointer file"
                    )
                generation_name = self.current_link.read_text(encoding="ascii").strip()
                if (
                    not generation_name
                    or Path(generation_name).name != generation_name
                    or not generation_name.startswith("generation-")
                ):
                    raise RenewalAgentError("identity current pointer is invalid")
                target = self.generations_dir / generation_name
            else:
                if not self.current_link.is_symlink():
                    raise RenewalAgentError(
                        "identity current must be a symlink to an immutable generation"
                    )
                target = self.current_link.resolve(strict=True)

            target = target.resolve(strict=True)
            target.relative_to(self.generations_dir.resolve(strict=True))
            if target.parent != self.generations_dir.resolve(strict=True):
                raise RenewalAgentError(
                    "identity current must point to a direct generation directory"
                )
            return target
        except RenewalAgentError:
            raise
        except (OSError, UnicodeError, ValueError) as exc:
            raise RenewalAgentError(
                "identity current does not identify a valid generation"
            ) from exc

    def _validate_layout(self):
        target = self._active_generation()
        for name in ("cert.pem", "key.pem"):
            path = target / name
            if not path.is_file() or path.is_symlink():
                raise RenewalAgentError(f"current identity is missing a regular {name} file")

    @property
    def certificate_path(self):
        return self._active_generation() / "cert.pem"

    @property
    def private_key_path(self):
        return self._active_generation() / "key.pem"

    @staticmethod
    def _publish_generation(identity_dir: Path, generation: Path):
        current = identity_dir / "current"
        temporary = identity_dir / (".current-" + secrets.token_hex(8))
        try:
            if os.name == "nt":
                # A regular file can be atomically replaced on Windows. Its
                # contents identify one immutable generation containing both
                # the certificate and its matching private key.
                fd = os.open(
                    temporary,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
                with os.fdopen(fd, "wb") as stream:
                    stream.write(generation.name.encode("ascii"))
                    stream.flush()
                    os.fsync(stream.fileno())
                NodeCertificateRenewalAgent._secure_identity_path(
                    temporary, directory=False
                )
                os.replace(temporary, current)
            else:
                os.symlink(
                    str(Path("generations") / generation.name),
                    temporary,
                )
                os.replace(temporary, current)
        finally:
            try:
                if temporary.is_symlink() or temporary.is_file():
                    temporary.unlink()
            except FileNotFoundError:
                pass

    def renew_if_due(self) -> RenewalAgentStatus:
        if not self._lock.acquire(blocking=False):
            raise RenewalAgentError("a certificate renewal is already in progress")
        try:
            self._validate_layout()
            self._retry_pending_reload()
            now = self.clock()
            if now.tzinfo is None:
                raise ValueError("renewal clock must be timezone-aware")
            try:
                old_cert = x509.load_pem_x509_certificate(self.certificate_path.read_bytes())
                old_san = old_cert.extensions.get_extension_for_class(SubjectAlternativeName).value
                old_uris = old_san.get_values_for_type(UniformResourceIdentifier)
                old_dns_names = tuple(old_san.get_values_for_type(x509.DNSName))
                old_ip_addresses = tuple(
                    str(address) for address in old_san.get_values_for_type(x509.IPAddress)
                )
            except (ValueError, x509.ExtensionNotFound) as exc:
                raise RenewalAgentError("current node certificate is invalid") from exc
            if old_uris != [NodeCertificateAuthority.identity_uri("node", self.node_id)]:
                raise RenewalAgentError("current certificate identity does not match this node")
            now = now.astimezone(timezone.utc)
            old_expiry = self._not_after(old_cert)
            if old_expiry <= now:
                raise RenewalAgentError("current node certificate has expired; renewal cannot use it")
            if old_expiry - now > self.renew_before:
                return RenewalAgentStatus.NOT_DUE

            # Preserve endpoint SANs (DNS/IP) from the active certificate.
            # A renewal must not silently remove the names used by the node's
            # inbound HTTPS command endpoint.
            new_key, csr = generate_identity_csr(
                "node",
                self.node_id,
                passphrase=self.key_passphrase,
                dns_names=old_dns_names,
                ip_addresses=old_ip_addresses,
            )
            client = self.client_factory(
                self.renewal_url, server_ca=self.server_ca,
                client_cert=str(self.certificate_path), client_key=str(self.private_key_path),
                client_key_password=self.key_passphrase,
            )
            result = client.renew(self.node_id, csr, valid_days=self.valid_days)
            if getattr(result, "node_id", None) != self.node_id:
                raise RenewalAgentError("renewal server returned a different node identity")
            self._validate_replacement(result.certificate_pem, csr, old_cert)
            generation = self._stage_generation(result.certificate_pem, new_key)
            # Persist reload intent before publishing the new generation. If
            # the process crashes at any point, a restarted agent can retry the
            # callback against whichever generation is currently active.
            marker_temp = self.identity_dir / (".reload-required-" + secrets.token_hex(8))
            self._write_file(marker_temp, generation.name.encode("ascii"))
            os.replace(marker_temp, self.reload_marker)
            self._fsync_dir(self.identity_dir)
            self._publish_generation(self.identity_dir, generation)
            self._fsync_dir(self.identity_dir)
            self._retry_pending_reload()
            return RenewalAgentStatus.RENEWED
        finally:
            self._lock.release()

    def run_forever(self, stop_event: threading.Event, *, interval_seconds: float = 300.0,
                    max_backoff_seconds: float = 3600.0,
                    on_error: Optional[Callable[[Exception], None]] = None):
        if isinstance(interval_seconds, bool) or not isinstance(interval_seconds, (int, float)) or interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive")
        if isinstance(max_backoff_seconds, bool) or not isinstance(max_backoff_seconds, (int, float)) or max_backoff_seconds < interval_seconds:
            raise ValueError("max_backoff_seconds must be at least interval_seconds")
        backoff = float(interval_seconds)
        while not stop_event.is_set():
            try:
                self.renew_if_due()
                backoff = float(interval_seconds)
            except Exception as exc:
                if on_error is not None:
                    on_error(exc)
                backoff = min(float(max_backoff_seconds), backoff * 2)
            try:
                delay = float(self.jitter(backoff))
            except Exception as exc:
                if on_error is not None:
                    on_error(exc)
                delay = backoff
            stop_event.wait(max(.1, min(float(max_backoff_seconds), delay)))

    def _retry_pending_reload(self):
        if not self.reload_marker.exists() or self.on_identity_rotated is None:
            return
        self.on_identity_rotated(
            str(self.certificate_path), str(self.private_key_path)
        )
        self.reload_marker.unlink()
        self._fsync_dir(self.identity_dir)

    def _validate_replacement(self, certificate_pem: bytes, csr_pem: bytes, old_cert: x509.Certificate):
        try:
            cert = x509.load_pem_x509_certificate(certificate_pem)
            csr = x509.load_pem_x509_csr(csr_pem)
            ca = x509.load_pem_x509_certificate(Path(self.server_ca).read_bytes())
            new_san = cert.extensions.get_extension_for_class(SubjectAlternativeName).value
            uris = new_san.get_values_for_type(UniformResourceIdentifier)
            dns_names = tuple(new_san.get_values_for_type(x509.DNSName))
            ip_addresses = tuple(
                str(address) for address in new_san.get_values_for_type(x509.IPAddress)
            )
            old_san = old_cert.extensions.get_extension_for_class(SubjectAlternativeName).value
            old_dns_names = tuple(old_san.get_values_for_type(x509.DNSName))
            old_ip_addresses = tuple(
                str(address) for address in old_san.get_values_for_type(x509.IPAddress)
            )
            names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        except (ValueError, x509.ExtensionNotFound) as exc:
            raise RenewalAgentError("renewal response contains an invalid certificate") from exc
        now = self.clock().astimezone(timezone.utc)
        if (cert.issuer != ca.subject or uris != [NodeCertificateAuthority.identity_uri("node", self.node_id)]
            or len(names) != 1 or names[0].value != self.node_id
            or cert.public_key().public_numbers() != csr.public_key().public_numbers()
            or dns_names != old_dns_names or ip_addresses != old_ip_addresses
            or self._not_before(cert) > now or self._not_after(cert) <= now
            or self._not_after(cert) < self._not_after(old_cert)):
            raise RenewalAgentError("renewal certificate identity, validity, or CSR key is invalid")
        try:
            ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
        except Exception as exc:
            raise RenewalAgentError("renewal certificate signature is not trusted by the configured CA") from exc

    def _stage_generation(self, cert_pem: bytes, key_pem: bytes) -> Path:
        generation = self.generations_dir / ("generation-" + secrets.token_hex(12))
        generation.mkdir(mode=0o700)
        if os.name == "nt":
            self._secure_identity_path(generation, directory=True)
        try:
            self._write_file(generation / "cert.pem", cert_pem)
            self._write_file(generation / "key.pem", key_pem)
            key = serialization.load_pem_private_key(key_pem, password=self.key_passphrase)
            cert = x509.load_pem_x509_certificate(cert_pem)
            if key.public_key().public_numbers() != cert.public_key().public_numbers():
                raise RenewalAgentError("staged private key does not match replacement certificate")
            self._fsync_dir(generation)
            return generation
        except Exception:
            shutil.rmtree(generation, ignore_errors=True)
            raise

    @staticmethod
    def _secure_identity_path(path: Path, *, directory: bool) -> None:
        """Restrict identity material to the current Windows account."""
        try:
            secure_private_path(path, directory=directory)
        except FileSecurityError as exc:
            raise RenewalAgentError(f"Unable to restrict identity permissions for {path}: {exc}") from exc

    @staticmethod
    def _write_file(path: Path, content: bytes):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            NodeCertificateRenewalAgent._secure_identity_path(path, directory=False)
        except Exception:
            os.close(fd)
            raise
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())

    @staticmethod
    def _fsync_dir(path: Path):
        # POSIX supports opening and fsyncing directory descriptors. Windows
        # does not support this pattern through os.open; file contents are
        # still flushed before the atomic generation switch.
        if os.name == "nt":
            return
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @staticmethod
    def _not_before(cert):
        value = getattr(cert, "not_valid_before_utc", None)
        return value if value is not None else cert.not_valid_before.replace(tzinfo=timezone.utc)

    @staticmethod
    def _not_after(cert):
        value = getattr(cert, "not_valid_after_utc", None)
        return value if value is not None else cert.not_valid_after.replace(tzinfo=timezone.utc)
