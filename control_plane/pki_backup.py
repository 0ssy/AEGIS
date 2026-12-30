"""Encrypted, integrity-checked backup and restore for the local AEGIS CA.

Backups contain the CA key, certificate, revocation database, and signed CRL.
The archive is encrypted with AES-256-GCM using a passphrase-derived key.
Restore is deliberately non-destructive: the destination must not exist.
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import sqlite3
import stat
import tempfile
from typing import Final
import zipfile
from io import BytesIO

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from .pki import NodeCertificateAuthority, NodeEnrollmentService, PKIError
from .file_security import secure_private_path


class PKIBackupError(RuntimeError):
    """A CA backup is invalid, cannot be decrypted, or cannot be restored."""


_MAGIC: Final[bytes] = b"AEGIS-CA-BACKUP\x01"
_MAGIC_V2: Final[bytes] = b"AEGIS-CA-BACKUP\x02"
_SALT_BYTES: Final[int] = 16
_NONCE_BYTES: Final[int] = 12
_KEY_BYTES: Final[int] = 32
_ITERATIONS: Final[int] = 600_000
_MAX_BACKUP_BYTES: Final[int] = 64 * 1024 * 1024
_FILES: Final[tuple[str, ...]] = (
    "ca-key.pem",
    "ca-cert.pem",
    "ca-crl.pem",
    "revocations.sqlite",
)
_FILES_V2: Final[tuple[str, ...]] = _FILES + ("enrollment.sqlite",)


def _derive_key(passphrase: bytes, salt: bytes) -> bytes:
    if not isinstance(passphrase, bytes) or len(passphrase) < 16:
        raise ValueError("backup passphrase must contain at least 16 bytes")
    return PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=_KEY_BYTES,
        salt=salt,
        iterations=_ITERATIONS,
    ).derive(passphrase)


def create_ca_backup(
    authority: NodeCertificateAuthority,
    *,
    passphrase: bytes,
    enrollment_service: NodeEnrollmentService | None = None,
) -> bytes:
    """Return an authenticated encrypted CA snapshot, optionally including enrollment tokens.

    Version 2 backups include the NodeEnrollmentService SQLite database. The
    enrollment lock is acquired before the CA lock, matching the lock order
    used by enrollment and certificate renewal operations.
    """
    if not isinstance(authority, NodeCertificateAuthority):
        raise TypeError("authority must be a NodeCertificateAuthority")
    if not isinstance(passphrase, bytes) or len(passphrase) < 16:
        raise ValueError("backup passphrase must contain at least 16 bytes")
    if enrollment_service is not None and (
        not isinstance(enrollment_service, NodeEnrollmentService)
        or enrollment_service.authority is not authority
    ):
        raise TypeError("enrollment_service must belong to the supplied CA authority")

    files = _FILES_V2 if enrollment_service is not None else _FILES
    magic = _MAGIC_V2 if enrollment_service is not None else _MAGIC
    lock = enrollment_service._lock if enrollment_service is not None else None

    def snapshot() -> bytes:
        with tempfile.TemporaryDirectory(prefix="aegis-ca-backup-") as temporary:
            root = Path(temporary)
            database_path = root / "revocations.sqlite"
            destination = sqlite3.connect(str(database_path))
            try:
                authority._db.backup(destination)
                destination.commit()
            finally:
                destination.close()

            enrollment_path = None
            if enrollment_service is not None:
                source_path = Path(enrollment_service.database_path)
                if source_path.is_symlink() or not source_path.is_file():
                    raise PKIBackupError(
                        "enrollment database is missing or unsafe; refusing a partial controller backup"
                    )
                enrollment_path = root / "enrollment.sqlite"
                enrollment_destination = sqlite3.connect(str(enrollment_path))
                try:
                    enrollment_service._db.backup(enrollment_destination)
                    enrollment_destination.commit()
                finally:
                    enrollment_destination.close()

            payload = BytesIO()
            with zipfile.ZipFile(payload, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                for name in files:
                    if name == "revocations.sqlite":
                        data = database_path.read_bytes()
                    elif name == "enrollment.sqlite":
                        assert enrollment_path is not None
                        data = enrollment_path.read_bytes()
                    else:
                        source = authority.storage_dir / name
                        if source.is_symlink() or not source.is_file():
                            raise PKIBackupError(
                                f"CA backup source is missing or unsafe: {name}"
                            )
                        data = source.read_bytes()
                    archive.writestr(name, data)
            plaintext = payload.getvalue()
            if len(plaintext) > _MAX_BACKUP_BYTES:
                raise PKIBackupError("CA backup exceeds the maximum supported size")
            salt = os.urandom(_SALT_BYTES)
            nonce = os.urandom(_NONCE_BYTES)
            key = _derive_key(passphrase, salt)
            ciphertext = AESGCM(key).encrypt(nonce, plaintext, magic)
            return magic + salt + nonce + ciphertext

    if lock is None:
        with authority._lock:
            return snapshot()
    with lock:
        with authority._lock:
            return snapshot()


def restore_ca_backup(
    backup: bytes,
    destination: str,
    *,
    backup_passphrase: bytes,
    ca_passphrase: bytes,
) -> Path:
    """Restore a CA backup into a new directory without overwriting existing data.

    The CA's own passphrase is used to validate the encrypted private key before
    the staged directory is atomically published at the requested destination.
    """
    if not isinstance(backup, bytes) or len(backup) > _MAX_BACKUP_BYTES:
        raise PKIBackupError("CA backup is missing or exceeds the maximum supported size")
    if backup.startswith(_MAGIC_V2):
        magic = _MAGIC_V2
        expected_files = _FILES_V2
        includes_enrollment = True
    elif backup.startswith(_MAGIC):
        magic = _MAGIC
        expected_files = _FILES
        includes_enrollment = False
    else:
        raise PKIBackupError("CA backup header is invalid")
    minimum = len(magic) + _SALT_BYTES + _NONCE_BYTES + 16
    if len(backup) < minimum:
        raise PKIBackupError("CA backup is truncated")
    if not isinstance(backup_passphrase, bytes) or len(backup_passphrase) < 16:
        raise ValueError("backup passphrase must contain at least 16 bytes")
    if not isinstance(ca_passphrase, bytes) or len(ca_passphrase) < 16:
        raise ValueError("CA passphrase must contain at least 16 bytes")

    offset = len(magic)
    salt = backup[offset:offset + _SALT_BYTES]
    offset += _SALT_BYTES
    nonce = backup[offset:offset + _NONCE_BYTES]
    ciphertext = backup[offset + _NONCE_BYTES:]
    try:
        plaintext = AESGCM(_derive_key(backup_passphrase, salt)).decrypt(
            nonce, ciphertext, magic
        )
    except InvalidTag as exc:
        raise PKIBackupError("CA backup authentication failed") from exc

    requested_target = Path(destination).expanduser()
    if requested_target.is_symlink():
        raise PKIBackupError("CA restore destination must not be a symbolic link")
    target = requested_target.resolve()
    if target.exists():
        raise PKIBackupError("CA restore destination already exists; refusing to overwrite")
    target.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=f".{target.name}.restore-", dir=target.parent))
    secure_private_path(stage, directory=True)
    published = False
    try:
        try:
            with zipfile.ZipFile(BytesIO(plaintext), "r") as archive:
                infos = archive.infolist()
                names = [info.filename for info in infos]
                if len(names) != len(expected_files) or set(names) != set(expected_files):
                    raise PKIBackupError("CA backup file manifest is incomplete or contains unexpected files")
                total = 0
                for info in infos:
                    mode = (info.external_attr >> 16) & 0xFFFF
                    if stat.S_ISLNK(mode) or stat.S_IFMT(mode) not in (0, stat.S_IFREG):
                        raise PKIBackupError("CA backup contains an unsupported filesystem entry")
                    if info.is_dir():
                        raise PKIBackupError("CA backup must not contain directory entries")
                    total += info.file_size
                    if info.file_size < 0 or total > _MAX_BACKUP_BYTES:
                        raise PKIBackupError("CA backup expands beyond the maximum supported size")
                    data = archive.read(info)
                    if len(data) != info.file_size:
                        raise PKIBackupError("CA backup entry length is inconsistent")
                    output = stage / info.filename
                    with output.open("xb") as handle:
                        if info.filename in {"ca-key.pem", "revocations.sqlite", "enrollment.sqlite"}:
                            secure_private_path(output)
                        handle.write(data)
                        handle.flush()
                        os.fsync(handle.fileno())
        except (zipfile.BadZipFile, OSError, KeyError) as exc:
            if isinstance(exc, PKIBackupError):
                raise
            raise PKIBackupError("CA backup archive is malformed") from exc

        secure_private_path(stage / "ca-key.pem")
        os.chmod(stage / "ca-cert.pem", 0o644)
        os.chmod(stage / "ca-crl.pem", 0o644)
        secure_private_path(stage / "revocations.sqlite")
        secure_private_path(stage, directory=True)
        if includes_enrollment:
            secure_private_path(stage / "enrollment.sqlite")

        database = sqlite3.connect(str(stage / "revocations.sqlite"))
        try:
            integrity = database.execute("PRAGMA integrity_check").fetchone()
            if integrity is None or integrity[0] != "ok":
                raise PKIBackupError("CA revocation database failed its integrity check")
            columns = {
                row[1] for row in database.execute("PRAGMA table_info(revoked_certificate)")
            }
            if columns != {"serial_number", "revoked_at", "reason"}:
                raise PKIBackupError("CA revocation database schema is invalid")
        except sqlite3.DatabaseError as exc:
            raise PKIBackupError("CA revocation database is malformed") from exc
        finally:
            database.close()

        if includes_enrollment:
            enrollment_database = sqlite3.connect(str(stage / "enrollment.sqlite"))
            try:
                integrity = enrollment_database.execute("PRAGMA integrity_check").fetchone()
                if integrity is None or integrity[0] != "ok":
                    raise PKIBackupError("enrollment token database failed its integrity check")
                columns = {
                    row[1] for row in enrollment_database.execute(
                        "PRAGMA table_info(enrollment_token)"
                    )
                }
                if columns != {"token_hash", "node_id", "expires_at", "consumed_at"}:
                    raise PKIBackupError("enrollment token database schema is invalid")
                invalid_rows = enrollment_database.execute(
                    "SELECT 1 FROM enrollment_token "
                    "WHERE length(token_hash) != 64 OR node_id = '' OR expires_at = '' LIMIT 1"
                ).fetchone()
                if invalid_rows is not None:
                    raise PKIBackupError("enrollment token database contains invalid records")
            except sqlite3.DatabaseError as exc:
                raise PKIBackupError("enrollment token database is malformed") from exc
            finally:
                enrollment_database.close()

        try:
            restored = NodeCertificateAuthority(str(stage), passphrase=ca_passphrase)
            try:
                certificate = restored._certificate
                if certificate.subject != certificate.issuer:
                    raise PKIBackupError("restored CA certificate is not self-signed")
                crl = x509.load_pem_x509_crl(restored.crl_pem)
                certificate.public_key().verify(
                    crl.signature,
                    crl.tbs_certlist_bytes,
                    ec.ECDSA(
                        crl.signature_hash_algorithm
                    ),
                )
            finally:
                restored.close()
        except (PKIError, InvalidSignature, ValueError, TypeError, OSError, AttributeError) as exc:
            if isinstance(exc, PKIBackupError):
                raise
            raise PKIBackupError("restored CA key, certificate, or revocation state is invalid") from exc

        os.replace(stage, target)
        secure_private_path(target, directory=True)
        published = True
        return target
    finally:
        if not published and stage.exists():
            shutil.rmtree(stage, ignore_errors=True)
