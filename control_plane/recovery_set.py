"""Package and atomically restore paired encrypted AEGIS recovery artifacts.

The CA and controller-state archives remain independently authenticated and
encrypted. This outer manifest binds them to one recovery point with SHA-256
digests; it is not a substitute for either component's authenticated format.
"""
from __future__ import annotations

from datetime import datetime, timezone
from io import BytesIO
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import zipfile

from .controller_state_backup import restore_controller_state_backup
from .pki import NodeCertificateAuthority
from .pki_backup import restore_ca_backup


class RecoverySetError(RuntimeError):
    """A paired recovery set is malformed or cannot be safely restored."""


_MANIFEST = "manifest.json"
_CA = "ca.backup"
_CONTROLLER = "controller-state.backup"
_VERSION = 1
_MAX_COMPONENT_BYTES = 256 * 1024 * 1024
_MAX_SET_BYTES = 2 * _MAX_COMPONENT_BYTES + 1024 * 1024


def build_recovery_set(
    ca_backup: bytes,
    controller_state_backup: bytes,
    *,
    created_at: datetime,
) -> bytes:
    """Bind two independently encrypted archives into one immutable recovery set."""
    if not isinstance(ca_backup, bytes) or not ca_backup or len(ca_backup) > _MAX_COMPONENT_BYTES:
        raise ValueError("CA backup must be non-empty bytes within the supported size")
    if not isinstance(controller_state_backup, bytes) or not controller_state_backup or len(controller_state_backup) > _MAX_COMPONENT_BYTES:
        raise ValueError("controller-state backup must be non-empty bytes within the supported size")
    if not isinstance(created_at, datetime) or created_at.tzinfo is None:
        raise ValueError("created_at must be a timezone-aware datetime")
    manifest = {
        "version": _VERSION,
        "created_at": created_at.astimezone(timezone.utc).isoformat(),
        "components": {
            _CA: {"sha256": hashlib.sha256(ca_backup).hexdigest(), "size": len(ca_backup)},
            _CONTROLLER: {
                "sha256": hashlib.sha256(controller_state_backup).hexdigest(),
                "size": len(controller_state_backup),
            },
        },
    }
    output = BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr(_MANIFEST, json.dumps(manifest, sort_keys=True, separators=(",", ":")))
        archive.writestr(_CA, ca_backup)
        archive.writestr(_CONTROLLER, controller_state_backup)
    result = output.getvalue()
    if len(result) > _MAX_SET_BYTES:
        raise RecoverySetError("recovery set exceeds the maximum supported size")
    return result


def read_recovery_set(data: bytes) -> tuple[dict, bytes, bytes]:
    """Validate the exact manifest and both component digests before returning bytes."""
    if not isinstance(data, bytes) or not data or len(data) > _MAX_SET_BYTES:
        raise RecoverySetError("recovery set is missing or exceeds the maximum size")
    try:
        with zipfile.ZipFile(BytesIO(data), "r") as archive:
            infos = archive.infolist()
            expected = {_MANIFEST, _CA, _CONTROLLER}
            names = [info.filename for info in infos]
            if len(names) != len(expected) or set(names) != expected:
                raise RecoverySetError("recovery set manifest is incomplete or unexpected")
            for info in infos:
                if info.is_dir() or info.file_size < 0 or info.file_size > _MAX_COMPONENT_BYTES:
                    raise RecoverySetError("recovery set contains an unsafe or oversized entry")
                if info.compress_type != zipfile.ZIP_STORED:
                    raise RecoverySetError("recovery set components must not be recompressed")
            manifest = json.loads(archive.read(_MANIFEST))
            ca_backup = archive.read(_CA)
            controller_backup = archive.read(_CONTROLLER)
    except (zipfile.BadZipFile, OSError, KeyError, json.JSONDecodeError) as exc:
        raise RecoverySetError("recovery set archive is malformed") from exc
    if not isinstance(manifest, dict) or manifest.get("version") != _VERSION:
        raise RecoverySetError("recovery set version is unsupported")
    components = manifest.get("components")
    if not isinstance(components, dict) or set(components) != {_CA, _CONTROLLER}:
        raise RecoverySetError("recovery set component manifest is invalid")
    for name, payload in ((_CA, ca_backup), (_CONTROLLER, controller_backup)):
        metadata = components.get(name)
        if (
            not isinstance(metadata, dict)
            or metadata.get("size") != len(payload)
            or metadata.get("sha256") != hashlib.sha256(payload).hexdigest()
        ):
            raise RecoverySetError(f"recovery set component failed integrity verification: {name}")
    return manifest, ca_backup, controller_backup


def restore_recovery_set(
    data: bytes,
    destination: str | os.PathLike[str],
    *,
    backup_passphrase: bytes,
    ca_passphrase: bytes,
) -> Path:
    """Restore both components under one new directory and publish atomically."""
    _, ca_backup, controller_backup = read_recovery_set(data)
    requested = Path(destination).expanduser()
    if requested.is_symlink():
        raise RecoverySetError("recovery-set destination must not be a symbolic link")
    target = requested.resolve()
    if target.exists():
        raise RecoverySetError("recovery-set destination already exists")
    target.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=f".{target.name}.recovery-", dir=target.parent))
    published = False
    try:
        pki_path = restore_ca_backup(
            ca_backup, stage / "pki",
            backup_passphrase=backup_passphrase,
            ca_passphrase=ca_passphrase,
        )
        controller_path = restore_controller_state_backup(
            controller_backup, stage / "controller",
            passphrase=backup_passphrase,
        )
        authority = NodeCertificateAuthority(str(pki_path), passphrase=ca_passphrase)
        try:
            if not authority.certificate_pem:
                raise RecoverySetError("restored CA certificate is empty")
        finally:
            authority.close()
        if not (controller_path / "nodes.json").is_file():
            raise RecoverySetError("restored controller state is incomplete")
        os.chmod(stage, 0o700)
        if os.name != "nt":
            descriptor = os.open(stage, os.O_RDONLY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        os.replace(stage, target)
        published = True
        if os.name != "nt":
            descriptor = os.open(target.parent, os.O_RDONLY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        return target
    finally:
        if not published:
            shutil.rmtree(stage, ignore_errors=True)
