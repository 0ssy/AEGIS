#!/usr/bin/env python3
"""Verify that an AEGIS storage root is backed by an active LUKS mapper."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from control_plane.volume_encryption import (
    LinuxLUKSEncryptionVerifier,
    VolumeEncryptionError,
)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--storage-root", required=True)
    args = parser.parse_args(argv)
    try:
        root = Path(args.storage_root).resolve(strict=True)
        volumes = root / "volumes"
        if not volumes.is_dir() or volumes.is_symlink():
            raise VolumeEncryptionError("storage root must contain a real volumes directory")
        verifier = LinuxLUKSEncryptionVerifier()
        root_verified = verifier.verify(root)
        volumes_verified = verifier.verify(volumes)
    except (OSError, ValueError, VolumeEncryptionError) as exc:
        print(json.dumps({"encrypted": False, "error": str(exc)}), file=sys.stderr)
        return 2
    if not root_verified or not volumes_verified:
        print(json.dumps({
            "encrypted": False,
            "error": "storage root and volumes directory must both use an active LUKS1/LUKS2 mapper",
        }), file=sys.stderr)
        return 2
    print(json.dumps({"encrypted": True, "method": "LUKS"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
