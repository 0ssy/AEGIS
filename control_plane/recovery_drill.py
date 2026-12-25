"""Perform a non-destructive end-to-end restore drill for an AEGIS recovery set."""
from __future__ import annotations

from pathlib import Path
import sqlite3
import tempfile
from typing import Any

from .node_store import NodeStateStore
from .pki import NodeCertificateAuthority
from .recovery_set import read_recovery_set, restore_recovery_set


_REQUIRED_STATE_TABLES = {
    "aegis_state_scope", "aegis_resource_state", "aegis_command_outbox",
    "agent_acknowledgement", "node_heartbeat",
}
_REQUIRED_SCHEDULER_TABLES = {
    "controller_lease", "workload_lease", "dispatch_record",
}


def _inspect_database(path: Path, required_tables: set[str]) -> dict[str, int]:
    # Path.as_uri handles drive letters and spaces correctly in SQLite URIs;
    # a POSIX-style `file:C:/...` URI is rejected on Windows.
    connection = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        integrity = connection.execute("PRAGMA integrity_check").fetchone()
        if integrity is None or integrity[0] != "ok":
            raise ValueError(f"restored database failed integrity check: {path.name}")
        tables = {
            row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        if not required_tables.issubset(tables):
            raise ValueError(f"restored database is missing required tables: {path.name}")
        counts: dict[str, int] = {}
        for table in sorted(required_tables):
            # Table identifiers come only from the fixed allow-list above.
            counts[table] = int(connection.execute(
                f'SELECT COUNT(*) FROM "{table}"'
            ).fetchone()[0])
        return counts
    finally:
        connection.close()


def run_recovery_drill(
    backup_path: str | Path,
    *,
    backup_passphrase: bytes,
    ca_passphrase: bytes,
) -> dict[str, Any]:
    """Restore a paired backup into a private temporary directory and reopen it.

    This drill never writes to the active AEGIS data directory. It validates the
    outer manifest, both encrypted components, CA key usability, node registry,
    and the desired-state and scheduler SQLite databases.
    """
    requested = Path(backup_path).expanduser()
    if requested.is_symlink() or not requested.is_file():
        raise ValueError("recovery-set backup must be an existing regular file, not a symlink")
    data = requested.read_bytes()
    manifest, _, _ = read_recovery_set(data)

    with tempfile.TemporaryDirectory(prefix="aegis-recovery-drill-") as temporary:
        restored = restore_recovery_set(
            data,
            Path(temporary) / "restored",
            backup_passphrase=backup_passphrase,
            ca_passphrase=ca_passphrase,
        )
        pki_path = restored / "pki"
        controller_path = restored / "controller"

        authority = NodeCertificateAuthority(str(pki_path), passphrase=ca_passphrase)
        try:
            certificate_loaded = bool(authority.certificate_pem)
            if not certificate_loaded:
                raise ValueError("restored CA certificate is empty")
            ca_serial = format(authority._certificate.serial_number, "x")
        finally:
            authority.close()

        registry = NodeStateStore(controller_path / "nodes.json").load()
        desired_counts = _inspect_database(
            controller_path / "desired-state.sqlite", _REQUIRED_STATE_TABLES
        )
        scheduler_counts = _inspect_database(
            controller_path / "scheduler.sqlite", _REQUIRED_SCHEDULER_TABLES
        )

        return {
            "success": True,
            "backup_file": requested.name,
            "created_at": manifest["created_at"],
            "checks": {
                "recovery_manifest_and_component_digests": "passed",
                "ca_private_key_and_certificate_open": "passed",
                "node_registry_schema_and_records": "passed",
                "desired_state_database_integrity_and_schema": "passed",
                "scheduler_database_integrity_and_schema": "passed",
                "atomic_staged_restore": "passed",
            },
            "restored_node_count": len(registry.list()),
            "ca_certificate_serial": ca_serial,
            "desired_state_row_counts": desired_counts,
            "scheduler_row_counts": scheduler_counts,
            "active_data_modified": False,
        }
