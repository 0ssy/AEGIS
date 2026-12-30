"""Local certificate authority and one-time node certificate enrollment."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import os
from pathlib import Path
import secrets
import sqlite3
import threading
from typing import Callable, Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from cryptography.x509 import (
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage,
    SubjectAlternativeName, SubjectKeyIdentifier, UniformResourceIdentifier,
)

from .nodes import NodeTrustState
from .file_security import secure_private_path


class PKIError(RuntimeError):
    """Certificate issuance, verification, or enrollment failed."""



def generate_identity_csr(
    kind: str, identity_id: str, *, passphrase: bytes,
    dns_names: tuple[str, ...] = (), ip_addresses: tuple[str, ...] = (),
) -> tuple[bytes, bytes]:
    """Generate an identity-bound private key and CSR on the enrolling node."""
    if not isinstance(passphrase, bytes) or len(passphrase) < 16:
        raise ValueError("identity key passphrase must contain at least 16 bytes")
    uri = NodeCertificateAuthority.identity_uri(kind, identity_id)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, identity_id),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AEGIS"),
    ])
    if not isinstance(dns_names, tuple) or any(
        not isinstance(item, str) or not item.strip() for item in dns_names
    ):
        raise ValueError("dns_names must be a tuple of non-empty strings")
    if not isinstance(ip_addresses, tuple) or any(
        not isinstance(item, str) or not item.strip() for item in ip_addresses
    ):
        raise ValueError("ip_addresses must be a tuple of IP address strings")
    san_values = [UniformResourceIdentifier(uri)]
    san_values.extend(x509.DNSName(item) for item in dns_names)
    san_values.extend(x509.IPAddress(ipaddress.ip_address(item)) for item in ip_addresses)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .add_extension(SubjectAlternativeName(san_values), critical=False)
        .sign(key, hashes.SHA256())
    )
    encrypted_key = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase),
    )
    return encrypted_key, csr.public_bytes(serialization.Encoding.PEM)


class NodeCertificateAuthority:
    """Self-hosted ECDSA CA with identity-bound certificates and revocation."""

    def __init__(self, storage_dir: str, *, passphrase: bytes):
        if not isinstance(passphrase, bytes) or len(passphrase) < 16:
            raise ValueError("CA passphrase must contain at least 16 bytes")
        self.storage_dir = Path(storage_dir).expanduser().resolve()
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        secure_private_path(self.storage_dir, directory=True)
        try:
            os.chmod(self.storage_dir, 0o700)
        except OSError:
            pass
        self.key_path = self.storage_dir / "ca-key.pem"
        self.cert_path = self.storage_dir / "ca-cert.pem"
        self.crl_path = self.storage_dir / "ca-crl.pem"
        self._passphrase = passphrase
        self._lock = threading.RLock()
        self._crl_listeners: dict[str, Callable[[str], None]] = {}
        self._last_crl_reload_errors: tuple[Exception, ...] = ()
        self._db = sqlite3.connect(
            str(self.storage_dir / "revocations.sqlite"),
            check_same_thread=False,
        )
        try:
            secure_private_path(self.storage_dir / "revocations.sqlite")
            self._db.execute(
            """CREATE TABLE IF NOT EXISTS revoked_certificate (
                serial_number TEXT PRIMARY KEY,
                revoked_at TEXT NOT NULL,
                reason TEXT NOT NULL
            )"""
            )
            self._db.commit()
            if self.key_path.exists() != self.cert_path.exists():
                raise PKIError("CA key/certificate pair is incomplete")
            if self.key_path.exists():
                self._key = serialization.load_pem_private_key(self.key_path.read_bytes(), password=passphrase)
                self._certificate = x509.load_pem_x509_certificate(self.cert_path.read_bytes())
                self._validate_ca()
            else:
                self._create_ca()
            self.generate_crl()
        except BaseException:
            self._db.close()
            raise

    @property
    def crl_reload_errors(self) -> tuple[Exception, ...]:
        """Failures from the most recent CRL listener notification."""
        with self._lock:
            return self._last_crl_reload_errors

    def register_crl_listener(self, listener: Callable[[str], None]) -> Callable[[], None]:
        """Register a TLS trust-store reload callback for each newly written CRL.

        The callback receives the path to the atomically published CRL file.
        The returned function unregisters the callback and is safe to call
        more than once.
        """
        if not callable(listener):
            raise ValueError("CRL listener must be callable")
        listener_id = secrets.token_hex(16)
        with self._lock:
            self._crl_listeners[listener_id] = listener

        def unregister():
            with self._lock:
                self._crl_listeners.pop(listener_id, None)
        return unregister

    @property
    def certificate_pem(self) -> bytes:
        return self.cert_path.read_bytes()

    @property
    def crl_pem(self) -> bytes:
        return self.crl_path.read_bytes()

    def _create_ca(self) -> None:
        self._key = ec.generate_private_key(ec.SECP384R1())
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "AEGIS Local Infrastructure CA"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AEGIS"),
        ])
        self._certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(self._key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                KeyUsage(
                    digital_signature=True, content_commitment=False,
                    key_encipherment=False, data_encipherment=False,
                    key_agreement=False, key_cert_sign=True, crl_sign=True,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            # RFC 5280 identifiers are required by strict X.509 path
            # validation (enabled by default in Python 3.13/OpenSSL 3.5).
            .add_extension(
                SubjectKeyIdentifier.from_public_key(self._key.public_key()),
                critical=False,
            )
            .add_extension(
                AuthorityKeyIdentifier.from_issuer_public_key(self._key.public_key()),
                critical=False,
            )
            .sign(self._key, hashes.SHA384())
        )
        with self.key_path.open("xb") as key_stream:
            secure_private_path(self.key_path)
            key_stream.write(self._key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(self._passphrase),
            ))
        self.cert_path.write_bytes(self._certificate.public_bytes(
            serialization.Encoding.PEM
        ))
        secure_private_path(self.key_path)
        os.chmod(self.cert_path, 0o644)

    def _validate_ca(self) -> None:
        if self._certificate.subject != self._certificate.issuer:
            raise PKIError("configured CA certificate is not self-signed")
        constraints = self._certificate.extensions.get_extension_for_class(
            BasicConstraints
        ).value
        if not constraints.ca:
            raise PKIError("configured certificate is not a CA")
        if self._certificate.public_key().public_numbers() != self._key.public_key().public_numbers():
            raise PKIError("CA private key does not match CA certificate")

    @staticmethod
    def identity_uri(kind: str, identity_id: str) -> str:
        if kind not in {"node", "controller"}:
            raise ValueError("identity kind must be node or controller")
        if not isinstance(identity_id, str) or not identity_id.strip():
            raise ValueError("identity_id is required")
        if "/" in identity_id or " " in identity_id:
            raise ValueError("identity_id contains unsupported URI characters")
        return f"spiffe://aegis/{kind}/{identity_id}"

    def generate_identity_csr(
        self, kind: str, identity_id: str, *, passphrase: bytes,
        dns_names: tuple[str, ...] = (), ip_addresses: tuple[str, ...] = (),
    ) -> tuple[bytes, bytes]:
        """Compatibility wrapper; the node supplies its own key passphrase."""
        return generate_identity_csr(
            kind, identity_id, passphrase=passphrase,
            dns_names=dns_names, ip_addresses=ip_addresses,
        )

    def issue_from_csr(
        self, kind: str, identity_id: str, csr_pem: bytes, *,
        valid_days: int = 30,
    ) -> bytes:
        expected_uri = self.identity_uri(kind, identity_id)
        if not isinstance(csr_pem, bytes) or not csr_pem:
            raise ValueError("CSR PEM is required")
        if not isinstance(valid_days, int) or isinstance(valid_days, bool) or not 1 <= valid_days <= 90:
            raise ValueError("certificate validity must be between 1 and 90 days")
        try:
            csr = x509.load_pem_x509_csr(csr_pem)
        except ValueError as exc:
            raise PKIError("CSR could not be parsed") from exc
        if not csr.is_signature_valid:
            raise PKIError("CSR signature is invalid")
        common_name = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if len(common_name) != 1 or common_name[0].value != identity_id:
            raise PKIError("CSR common name does not match requested identity")
        try:
            uris = csr.extensions.get_extension_for_class(
                SubjectAlternativeName
            ).value.get_values_for_type(UniformResourceIdentifier)
        except x509.ExtensionNotFound as exc:
            raise PKIError("CSR must contain an identity URI SAN") from exc
        if uris != [expected_uri]:
            raise PKIError("CSR identity URI SAN does not match requested identity")
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        cert = (
            x509.CertificateBuilder()
            .subject_name(csr.subject)
            .issuer_name(self._certificate.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=valid_days))
            .add_extension(
                csr.extensions.get_extension_for_class(SubjectAlternativeName).value,
                critical=False,
            )
            .add_extension(BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                AuthorityKeyIdentifier.from_issuer_public_key(self._key.public_key()),
                critical=False,
            )
            .add_extension(
                SubjectKeyIdentifier.from_public_key(csr.public_key()),
                critical=False,
            )
            .add_extension(
                ExtendedKeyUsage([
                    ExtendedKeyUsageOID.CLIENT_AUTH,
                    ExtendedKeyUsageOID.SERVER_AUTH,
                ]),
                critical=False,
            )
            .sign(self._key, hashes.SHA384())
        )
        return cert.public_bytes(serialization.Encoding.PEM)

    def verify_identity(
        self, certificate_pem: bytes, kind: str, identity_id: str,
    ) -> bool:
        expected_uri = self.identity_uri(kind, identity_id)
        try:
            cert = x509.load_pem_x509_certificate(certificate_pem)
            if cert.issuer != self._certificate.subject:
                return False
            if cert.signature_algorithm_oid != self._certificate.signature_algorithm_oid:
                # Issuer signature algorithms can differ from leaf key algorithms;
                # this check is intentionally not used as a trust decision.
                pass
            self._certificate.public_key().verify(
                cert.signature, cert.tbs_certificate_bytes,
                ec.ECDSA(cert.signature_hash_algorithm),
            )
            now = datetime.now(timezone.utc).replace(tzinfo=None)
            if not cert.not_valid_before <= now <= cert.not_valid_after:
                return False
            uris = cert.extensions.get_extension_for_class(
                SubjectAlternativeName
            ).value.get_values_for_type(UniformResourceIdentifier)
            if expected_uri not in uris:
                return False
            extended_usage = cert.extensions.get_extension_for_class(ExtendedKeyUsage).value
            if (
                ExtendedKeyUsageOID.CLIENT_AUTH not in extended_usage
                or ExtendedKeyUsageOID.SERVER_AUTH not in extended_usage
            ):
                return False
            return not self.is_revoked(cert.serial_number)
        except (ValueError, x509.ExtensionNotFound, TypeError, InvalidSignature):
            return False


    def verify_peer_identity(
        self, certificate_der: bytes, kind: str, identity_id: str,
    ) -> bool:
        """Verify an mTLS peer certificate's CA chain, SAN identity and revocation."""
        try:
            cert = x509.load_der_x509_certificate(certificate_der)
            pem = cert.public_bytes(serialization.Encoding.PEM)
        except (ValueError, TypeError):
            return False
        return self.verify_identity(pem, kind, identity_id)

    def is_revoked(self, serial_number: int) -> bool:
        with self._lock:
            row = self._db.execute(
                "SELECT 1 FROM revoked_certificate WHERE serial_number=?",
                (str(serial_number),),
            ).fetchone()
            return row is not None

    def revoke(self, serial_number: int, *, reason: str = "unspecified") -> None:
        if not isinstance(serial_number, int) or isinstance(serial_number, bool) or serial_number < 1:
            raise ValueError("serial_number must be a positive integer")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("revocation reason is required")
        with self._lock:
            self._db.execute(
                """INSERT OR IGNORE INTO revoked_certificate
                   (serial_number,revoked_at,reason) VALUES(?,?,?)""",
                (str(serial_number), datetime.now(timezone.utc).isoformat(), reason),
            )
            self._db.commit()
            self.generate_crl()

    def generate_crl(self) -> bytes:
        with self._lock:
            rows = self._db.execute(
                "SELECT serial_number,revoked_at FROM revoked_certificate ORDER BY serial_number"
            ).fetchall()
            now = datetime.now(timezone.utc).replace(tzinfo=None)
            builder = (
                x509.CertificateRevocationListBuilder()
                .issuer_name(self._certificate.subject)
                .last_update(now - timedelta(minutes=1))
                .next_update(now + timedelta(days=7))
            )
            for serial, revoked_at in rows:
                revoked = (
                    x509.RevokedCertificateBuilder()
                    .serial_number(int(serial))
                    .revocation_date(datetime.fromisoformat(revoked_at).replace(tzinfo=None))
                    .build()
                )
                builder = builder.add_revoked_certificate(revoked)
            crl = builder.sign(self._key, hashes.SHA384())
            pem = crl.public_bytes(serialization.Encoding.PEM)
            self.crl_path.write_bytes(pem)
            try:
                os.chmod(self.crl_path, 0o644)
            except OSError:
                pass
            listeners = tuple(self._crl_listeners.values())
            failures = []
            for listener in listeners:
                try:
                    listener(str(self.crl_path))
                except Exception as exc:
                    failures.append(exc)
            # Revocation and CRL publication are durable even if a live
            # listener cannot reload. Application-level peer verification
            # checks this CA database on every request, so an old certificate
            # remains rejected while the listener reload is retried/alerted.
            self._last_crl_reload_errors = tuple(failures)
            return pem


    def close(self) -> None:
        with self._lock:
            self._db.close()


class NodeEnrollmentService:
    """Issue one-time bootstrap tokens and enroll registered AEGIS nodes."""

    def __init__(self, *, fleet, authority: NodeCertificateAuthority, database_path: str):
        self.fleet = fleet
        self.authority = authority
        self._lock = threading.RLock()
        requested_database = Path(database_path).expanduser()
        if requested_database.is_symlink():
            raise ValueError("enrollment database must not be a symbolic link")
        database = requested_database.resolve()
        database.parent.mkdir(parents=True, exist_ok=True)
        self.database_path = str(database)
        try:
            self._db = sqlite3.connect(str(database), check_same_thread=False)
            secure_private_path(database)
            self._db.execute(
                """CREATE TABLE IF NOT EXISTS enrollment_token (
                    token_hash TEXT PRIMARY KEY,
                    node_id TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    consumed_at TEXT
                )"""
            )
            self._db.commit()
        except BaseException:
            if hasattr(self, "_db"):
                self._db.close()
            raise

    def issue_bootstrap_token(self, node_id: str, *, ttl_seconds: int = 900) -> str:
        if not isinstance(ttl_seconds, int) or isinstance(ttl_seconds, bool) or not 60 <= ttl_seconds <= 3600:
            raise ValueError("bootstrap token TTL must be between 60 and 3600 seconds")
        record = self.fleet.get(node_id)
        if record.trust_state == NodeTrustState.REVOKED:
            raise PermissionError("revoked nodes cannot enroll or rotate certificates")
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        expires = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
        with self._lock:
            self._db.execute(
                "INSERT INTO enrollment_token(token_hash,node_id,expires_at) VALUES(?,?,?)",
                (token_hash, node_id, expires.isoformat()),
            )
            self._db.commit()
        return token

    def enroll(
        self, node_id: str, token: str, csr_pem: bytes, *,
        valid_days: int = 30,
    ) -> bytes:
        if not isinstance(token, str) or not token:
            raise PermissionError("bootstrap token is invalid")
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        now = datetime.now(timezone.utc)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    """SELECT node_id,expires_at,consumed_at FROM enrollment_token
                       WHERE token_hash=?""",
                    (token_hash,),
                ).fetchone()
                if row is None or row[0] != node_id or row[2] is not None:
                    raise PermissionError("bootstrap token is invalid or already consumed")
                expires = datetime.fromisoformat(row[1])
                if expires.tzinfo is None or expires.astimezone(timezone.utc) <= now:
                    raise PermissionError("bootstrap token has expired")
                record = self.fleet.get(node_id)
                if record.trust_state == NodeTrustState.REVOKED:
                    raise PermissionError("revoked nodes cannot enroll")
                certificate = self.authority.issue_from_csr(
                    "node", node_id, csr_pem, valid_days=valid_days,
                )
                cursor = self._db.execute(
                    "UPDATE enrollment_token SET consumed_at=? WHERE token_hash=? AND consumed_at IS NULL",
                    (now.isoformat(), token_hash),
                )
                if cursor.rowcount != 1:
                    raise PermissionError("bootstrap token was consumed concurrently")
                self._db.commit()
                return certificate
            except Exception:
                self._db.rollback()
                raise

    def renew_authenticated_certificate(
        self, node_id: str, csr_pem: bytes,
        authenticated_peer_certificate_pem: bytes, *, valid_days: int = 30,
    ) -> bytes:
        """Renew the mTLS-authenticated node certificate without a bootstrap token.

        The peer certificate MUST come from the TLS transport's verified peer
        identity, never from an untrusted request field. The new CSR proves
        possession of the replacement private key; its identity URI is checked
        by the CA. Issuance succeeds before the authenticated old serial is
        revoked, so a failed issuance never strands the node without a valid
        certificate.
        """
        if not self.authority.verify_identity(
            authenticated_peer_certificate_pem, "node", node_id
        ):
            raise PermissionError(
                "certificate renewal requires a currently valid authenticated node certificate"
            )
        record = self.fleet.get(node_id)
        if record.trust_state == NodeTrustState.REVOKED:
            raise PermissionError("revoked nodes cannot renew certificates")
        try:
            old_certificate = x509.load_pem_x509_certificate(
                authenticated_peer_certificate_pem
            )
        except ValueError as exc:
            raise PermissionError("authenticated peer certificate is invalid") from exc
        with self._lock:
            # Re-check inside the lock so concurrent renewals cannot both
            # replace the same certificate and leave multiple active serials.
            if not self.authority.verify_identity(
                authenticated_peer_certificate_pem, "node", node_id
            ):
                raise PermissionError("authenticated node certificate is no longer valid")
            replacement = self.authority.issue_from_csr(
                "node", node_id, csr_pem, valid_days=valid_days,
            )
            self.authority.revoke(old_certificate.serial_number, reason="renewed")
            return replacement

    def rotate_certificate(
        self, node_id: str, token: str, csr_pem: bytes,
        old_certificate_pem: bytes, *, valid_days: int = 30,
    ) -> bytes:
        """Issue a replacement identity certificate, then revoke the old serial."""
        try:
            old_certificate = x509.load_pem_x509_certificate(old_certificate_pem)
            old_uris = old_certificate.extensions.get_extension_for_class(
                SubjectAlternativeName
            ).value.get_values_for_type(UniformResourceIdentifier)
        except (ValueError, x509.ExtensionNotFound) as exc:
            raise PermissionError("old certificate is not a valid AEGIS node certificate") from exc
        if (
            old_certificate.issuer != self.authority._certificate.subject
            or self.authority.identity_uri("node", node_id) not in old_uris
        ):
            raise PermissionError("old certificate does not belong to the requested node")
        with self._lock:
            replacement = self.enroll(
                node_id, token, csr_pem, valid_days=valid_days,
            )
            self.authority.revoke(old_certificate.serial_number, reason="rotated")
            return replacement


    def close(self) -> None:
        with self._lock:
            self._db.close()
