"""Run an isolated AEGIS paired-recovery restore drill."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

from control_plane.recovery_drill import run_recovery_drill


def _secret(path_value: str, label: str) -> bytes:
    path = Path(path_value).expanduser()
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{label} must be an existing regular file, not a symlink")
    if os.name != "nt" and path.stat().st_mode & 0o077:
        raise ValueError(f"{label} permissions must be owner-only (0600)")
    value = path.read_bytes().rstrip(b"\\r\\n")
    if len(value) < 16:
        raise ValueError(f"{label} must contain at least 16 bytes")
    return value


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Restore an encrypted AEGIS recovery set in isolation and verify every component."
    )
    parser.add_argument("--backup", required=True, help="path to aegis-recovery-set-*.backup")
    parser.add_argument("--ca-passphrase-file", required=True)
    parser.add_argument("--backup-passphrase-file", required=True)
    args = parser.parse_args(argv)
    try:
        ca_secret = _secret(args.ca_passphrase_file, "CA passphrase file")
        backup_secret = _secret(args.backup_passphrase_file, "backup passphrase file")
        if ca_secret == backup_secret:
            raise ValueError("CA and backup passphrases must be different")
        result = run_recovery_drill(
            args.backup,
            backup_passphrase=backup_secret,
            ca_passphrase=ca_secret,
        )
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(json.dumps({"success": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
