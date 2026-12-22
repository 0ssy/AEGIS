"""Administrative CLI for managing a node-local AEGIS storage provider."""
from __future__ import annotations

import argparse
from dataclasses import asdict, is_dataclass
import json
import sys
from typing import Optional, Sequence

from .storage import LocalFilesystemVolumeProvider, StorageError
from .volume_encryption import LinuxLUKSEncryptionVerifier, VolumeEncryptionError


def _record(value):
    if is_dataclass(value):
        result = asdict(value)
    elif isinstance(value, (tuple, list)):
        return [_record(item) for item in value]
    else:
        result = value
    if isinstance(result, dict):
        result.pop("path", None)
        result.pop("archive_path", None)
    return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis-storage",
        description="Manage node-local AEGIS persistent volumes and portable backups.",
    )
    parser.add_argument("--root-dir", required=True, help="Node-local AEGIS storage root")
    parser.add_argument("--node-id", required=True, help="Stable AEGIS node identity")
    parser.add_argument(
        "--require-encrypted-storage",
        action="store_true",
        help="Fail unless the storage root is backed by an active LUKS mapper",
    )
    groups = parser.add_subparsers(dest="group", required=True)

    volume = groups.add_parser("volume")
    volume_actions = volume.add_subparsers(dest="action", required=True)
    create_volume = volume_actions.add_parser("create")
    create_volume.add_argument("--scope", required=True)
    create_volume.add_argument("--volume-id", required=True)
    create_volume.add_argument("--capacity-bytes", required=True, type=int)
    list_volume = volume_actions.add_parser("list")
    list_volume.add_argument("--scope", required=True)
    delete_volume = volume_actions.add_parser("delete")
    delete_volume.add_argument("--scope", required=True)
    delete_volume.add_argument("--volume-id", required=True)

    snapshot = groups.add_parser("snapshot")
    snapshot_actions = snapshot.add_subparsers(dest="action", required=True)
    create_snapshot = snapshot_actions.add_parser("create")
    create_snapshot.add_argument("--scope", required=True)
    create_snapshot.add_argument("--volume-id", required=True)
    create_snapshot.add_argument("--snapshot-id")
    list_snapshot = snapshot_actions.add_parser("list")
    list_snapshot.add_argument("--scope", required=True)
    list_snapshot.add_argument("--volume-id")
    restore_snapshot = snapshot_actions.add_parser("restore")
    restore_snapshot.add_argument("--snapshot-id", required=True)
    restore_snapshot.add_argument("--new-volume-id", required=True)
    restore_snapshot.add_argument("--capacity-bytes", type=int)
    delete_snapshot = snapshot_actions.add_parser("delete")
    delete_snapshot.add_argument("--snapshot-id", required=True)

    backup = groups.add_parser("backup")
    backup_actions = backup.add_subparsers(dest="action", required=True)
    create_backup = backup_actions.add_parser("create")
    create_backup.add_argument("--snapshot-id", required=True)
    create_backup.add_argument("--backup-id")
    list_backup = backup_actions.add_parser("list")
    list_backup.add_argument("--scope", required=True)
    list_backup.add_argument("--volume-id")
    import_backup = backup_actions.add_parser("import")
    import_backup.add_argument("--filename", required=True)
    import_backup.add_argument("--backup-id", required=True)
    import_backup.add_argument("--scope", required=True)
    import_backup.add_argument("--sha256", required=True)
    restore_backup = backup_actions.add_parser("restore")
    restore_backup.add_argument("--backup-id", required=True)
    restore_backup.add_argument("--new-volume-id", required=True)
    restore_backup.add_argument("--capacity-bytes", type=int)
    delete_backup = backup_actions.add_parser("delete")
    delete_backup.add_argument("--backup-id", required=True)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parser().parse_args(argv)
    provider = None
    try:
        provider = LocalFilesystemVolumeProvider(
            root_dir=args.root_dir,
            node_id=args.node_id,
            require_encrypted_storage=args.require_encrypted_storage,
            encryption_verifier=(
                LinuxLUKSEncryptionVerifier()
                if args.require_encrypted_storage else None
            ),
        )
        if args.group == "volume" and args.action == "create":
            result = provider.provision(args.scope, args.volume_id, args.capacity_bytes)
        elif args.group == "volume" and args.action == "list":
            result = provider.list_volumes(args.scope)
        elif args.group == "volume" and args.action == "delete":
            result = {"deleted": provider.delete(args.scope, args.volume_id)}
        elif args.group == "snapshot" and args.action == "create":
            result = provider.create_snapshot(args.scope, args.volume_id, args.snapshot_id)
        elif args.group == "snapshot" and args.action == "list":
            result = provider.list_snapshots(args.scope, args.volume_id)
        elif args.group == "snapshot" and args.action == "restore":
            result = provider.restore_snapshot(
                args.snapshot_id, args.new_volume_id, capacity_bytes=args.capacity_bytes
            )
        elif args.group == "snapshot" and args.action == "delete":
            result = {"deleted": provider.delete_snapshot(args.snapshot_id)}
        elif args.group == "backup" and args.action == "create":
            result = provider.create_backup(args.snapshot_id, args.backup_id)
        elif args.group == "backup" and args.action == "list":
            result = provider.list_backups(args.scope, args.volume_id)
        elif args.group == "backup" and args.action == "import":
            result = provider.import_backup_file(
                args.filename, args.backup_id,
                expected_sha256=args.sha256, scope=args.scope,
            )
        elif args.group == "backup" and args.action == "restore":
            result = provider.restore_backup(
                args.backup_id, args.new_volume_id, capacity_bytes=args.capacity_bytes
            )
        elif args.group == "backup" and args.action == "delete":
            result = {"deleted": provider.delete_backup(args.backup_id)}
        else:
            raise ValueError("unsupported storage command")
        print(json.dumps(_record(result), sort_keys=True))
        return 0
    except (StorageError, VolumeEncryptionError, ValueError, OSError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2
    finally:
        if provider is not None:
            provider.close()


if __name__ == "__main__":
    raise SystemExit(main())
