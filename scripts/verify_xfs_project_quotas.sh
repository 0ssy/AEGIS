#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: run this acceptance test as root (sudo)." >&2
  exit 2
fi

BASE="${1:-/var/lib/aegis}"
if [[ ! -d "$BASE" ]]; then
  echo "ERROR: base directory does not exist: $BASE" >&2
  exit 2
fi

FSTYPE="$(findmnt -n -o FSTYPE --target "$BASE")"
OPTIONS="$(findmnt -n -o OPTIONS --target "$BASE")"
if [[ "$FSTYPE" != "xfs" ]]; then
  echo "ERROR: expected XFS at $BASE, found $FSTYPE" >&2
  exit 2
fi
if [[ ",$OPTIONS," != *",prjquota,"* && ",$OPTIONS," != *",pquota,"* ]]; then
  echo "ERROR: XFS mount must include prjquota or pquota (options: $OPTIONS)" >&2
  exit 2
fi
command -v xfs_quota >/dev/null
command -v findmnt >/dev/null

ROOT="$(mktemp -d "$BASE/.aegis-xfs-quota.XXXXXX")"
export AEGIS_XFS_ACCEPTANCE_ROOT="$ROOT"
cleanup() {
  rm -rf -- "$ROOT"
}
trap cleanup EXIT

PYTHONPATH=. python - <<'PY'
import errno
import os
from pathlib import Path

from control_plane.storage import LocalFilesystemVolumeProvider
from control_plane.xfs_quota import XFSProjectQuotaBackend

root = os.environ["AEGIS_XFS_ACCEPTANCE_ROOT"]
provider = LocalFilesystemVolumeProvider(
    root_dir=root,
    node_id="xfs-quota-acceptance",
    quota_backend=XFSProjectQuotaBackend(),
)
try:
    volume = provider.provision(
        "acceptance", "hard-limit", 1024 * 1024
    )
    assert volume.quota_enforced is True
    payload = Path(volume.path) / "beyond-quota.bin"
    descriptor = os.open(payload, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    quota_denied = False
    try:
        chunk = b"x" * (64 * 1024)
        for _ in range(128):
            os.write(descriptor, chunk)
            os.fsync(descriptor)
    except OSError as exc:
        if exc.errno != errno.EDQUOT:
            raise
        quota_denied = True
    finally:
        os.close(descriptor)

    if not quota_denied:
        raise SystemExit("FAIL: XFS did not return EDQUOT after the 1 MiB volume limit")
    current = provider.get_volume("acceptance", "hard-limit")
    if current.used_bytes > current.capacity_bytes:
        raise SystemExit("FAIL: reported volume bytes exceed configured capacity")
    print(
        "PASS: XFS kernel enforced the 1 MiB project quota; "
        f"observed {current.used_bytes} bytes before EDQUOT."
    )
    provider.delete("acceptance", "hard-limit")

    inode_volume = provider.provision(
        "acceptance", "inode-limit", 1024 * 1024, inode_limit=64
    )
    assert inode_volume.quota_enforced is True
    assert inode_volume.inode_quota_enforced is True
    assert inode_volume.inode_limit == 64
    inode_denied = False
    for index in range(256):
        try:
            (Path(inode_volume.path) / f"inode-{index:04d}.dat").touch(
                exist_ok=False
            )
        except OSError as exc:
            if exc.errno != errno.EDQUOT:
                raise
            inode_denied = True
            break
    if not inode_denied:
        raise SystemExit(
            "FAIL: XFS did not return EDQUOT after the 64-inode volume limit"
        )
    verified = provider.get_volume("acceptance", "inode-limit")
    if verified.inode_limit != 64 or not verified.inode_quota_enforced:
        raise SystemExit("FAIL: inode quota metadata is not verified on read")
    print(
        "PASS: XFS kernel enforced the 64-inode project quota; "
        f"created {index} files before EDQUOT."
    )
    provider.delete("acceptance", "inode-limit")
finally:
    provider.close()
PY
