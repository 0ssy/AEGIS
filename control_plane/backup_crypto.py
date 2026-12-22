"""Streaming authenticated encryption for portable AEGIS volume backups."""
from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


MAGIC = b"AEGIS-VOLUME-BACKUP\x01"
NONCE_BYTES = 12
TAG_BYTES = 16
CHUNK_BYTES = 1024 * 1024
KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class BackupEncryptionError(RuntimeError):
    """Backup encryption metadata, key, or authentication is invalid."""


def validate_keyring(keyring: Mapping[str, bytes]) -> dict[str, bytes]:
    if not isinstance(keyring, Mapping) or not keyring:
        raise ValueError("backup_keyring must be a non-empty mapping")
    normalized = {}
    for key_id, key in keyring.items():
        if not isinstance(key_id, str) or not KEY_ID_PATTERN.fullmatch(key_id):
            raise ValueError("backup key IDs must be safe 1-64 character identifiers")
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("backup encryption keys must be exactly 32 bytes")
        normalized[key_id] = key
    return normalized


def is_encrypted_backup(path: Path) -> bool:
    with Path(path).open("rb") as handle:
        return handle.read(len(MAGIC)) == MAGIC


def encrypted_backup_key_id(path: Path) -> str:
    with Path(path).open("rb") as handle:
        if handle.read(len(MAGIC)) != MAGIC:
            raise BackupEncryptionError("backup encryption header is invalid")
        length_raw = handle.read(1)
        if len(length_raw) != 1 or length_raw[0] < 1 or length_raw[0] > 64:
            raise BackupEncryptionError("backup key ID header is invalid")
        raw_key_id = handle.read(length_raw[0])
        if len(raw_key_id) != length_raw[0]:
            raise BackupEncryptionError("backup key ID header is truncated")
        try:
            key_id = raw_key_id.decode("ascii")
        except UnicodeDecodeError as exc:
            raise BackupEncryptionError("backup key ID is not ASCII") from exc
        if not KEY_ID_PATTERN.fullmatch(key_id):
            raise BackupEncryptionError("backup key ID is invalid")
        return key_id


def encrypt_file(source: Path, destination: Path, *, key_id: str, key: bytes) -> None:
    if not isinstance(key_id, str) or not KEY_ID_PATTERN.fullmatch(key_id):
        raise ValueError("backup key ID is invalid")
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("backup encryption key must be exactly 32 bytes")
    source = Path(source)
    destination = Path(destination)
    if source.is_symlink() or not source.is_file():
        raise BackupEncryptionError("backup encryption source must be a regular file")
    if destination.exists() or destination.is_symlink():
        raise BackupEncryptionError("backup encryption destination already exists")

    nonce = os.urandom(NONCE_BYTES)
    raw_key_id = key_id.encode("ascii")
    header = MAGIC + bytes((len(raw_key_id),)) + raw_key_id + nonce
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(header)
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as output, source.open("rb") as input_file:
            output.write(header)
            for chunk in iter(lambda: input_file.read(CHUNK_BYTES), b""):
                output.write(encryptor.update(chunk))
            output.write(encryptor.finalize())
            output.write(encryptor.tag)
            output.flush()
            os.fsync(output.fileno())
    except Exception:
        destination.unlink(missing_ok=True)
        raise


def decrypt_file(
    source: Path,
    destination: Path,
    *,
    keyring: Mapping[str, bytes],
    max_plaintext_bytes: int,
) -> str:
    source = Path(source)
    destination = Path(destination)
    if source.is_symlink() or not source.is_file():
        raise BackupEncryptionError("encrypted backup source must be a regular file")
    if destination.exists() or destination.is_symlink():
        raise BackupEncryptionError("backup decryption destination already exists")
    if not isinstance(max_plaintext_bytes, int) or isinstance(max_plaintext_bytes, bool) or max_plaintext_bytes < 1:
        raise ValueError("max_plaintext_bytes must be a positive integer")

    with source.open("rb") as input_file:
        if input_file.read(len(MAGIC)) != MAGIC:
            raise BackupEncryptionError("backup encryption header is invalid")
        length_raw = input_file.read(1)
        if len(length_raw) != 1 or length_raw[0] < 1 or length_raw[0] > 64:
            raise BackupEncryptionError("backup key ID header is invalid")
        raw_key_id = input_file.read(length_raw[0])
        if len(raw_key_id) != length_raw[0]:
            raise BackupEncryptionError("backup key ID header is truncated")
        try:
            key_id = raw_key_id.decode("ascii")
        except UnicodeDecodeError as exc:
            raise BackupEncryptionError("backup key ID is not ASCII") from exc
        if not KEY_ID_PATTERN.fullmatch(key_id):
            raise BackupEncryptionError("backup key ID is invalid")
        key = keyring.get(key_id)
        if not isinstance(key, bytes) or len(key) != 32:
            raise BackupEncryptionError(f"backup decryption key is unavailable: {key_id}")
        nonce = input_file.read(NONCE_BYTES)
        if len(nonce) != NONCE_BYTES:
            raise BackupEncryptionError("backup nonce is truncated")
        header = MAGIC + length_raw + raw_key_id + nonce
        header_size = len(header)
        input_file.seek(0, os.SEEK_END)
        total_size = input_file.tell()
        ciphertext_size = total_size - header_size - TAG_BYTES
        if ciphertext_size < 0 or ciphertext_size > max_plaintext_bytes:
            raise BackupEncryptionError("encrypted backup size is invalid or exceeds the configured limit")
        input_file.seek(total_size - TAG_BYTES)
        tag = input_file.read(TAG_BYTES)
        if len(tag) != TAG_BYTES:
            raise BackupEncryptionError("backup authentication tag is truncated")
        input_file.seek(header_size)

        decryptor = Cipher(
            algorithms.AES(key), modes.GCM(nonce, tag)
        ).decryptor()
        decryptor.authenticate_additional_data(header)
        destination.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        remaining = ciphertext_size
        try:
            with os.fdopen(descriptor, "wb") as output:
                while remaining:
                    chunk = input_file.read(min(CHUNK_BYTES, remaining))
                    if not chunk:
                        raise BackupEncryptionError("encrypted backup ciphertext is truncated")
                    remaining -= len(chunk)
                    output.write(decryptor.update(chunk))
                output.write(decryptor.finalize())
                output.flush()
                os.fsync(output.fileno())
        except InvalidTag as exc:
            destination.unlink(missing_ok=True)
            raise BackupEncryptionError("encrypted backup authentication failed") from exc
        except Exception:
            destination.unlink(missing_ok=True)
            raise
    return key_id
