"""Cross-platform restrictive permissions for private AEGIS files and directories."""
from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess


def secure_private_path(path: str | Path, *, directory: bool = False) -> Path:
    """Restrict a private path to the current account (POSIX mode or Windows ACL).

    On Windows, inherited permissions are removed before granting Full Control
    to the current user's SID. Directories grant inheritance to their children.
    """
    target = Path(path)
    if target.is_symlink() or not target.exists():
        raise OSError(f"private path must exist and must not be a symlink: {target}")
    if os.name != "nt":
        os.chmod(target, 0o700 if directory else 0o600)
        return target

    system_root = Path(os.environ.get("WINDIR", r"C:\Windows"))
    whoami = system_root / "System32" / "whoami.exe"
    icacls = system_root / "System32" / "icacls.exe"
    identity = subprocess.run(
        [str(whoami), "/user", "/fo", "list"],
        capture_output=True, text=True, check=True,
    )
    match = re.search(r"\b(S-1-\d+(?:-\d+)+)\b", identity.stdout)
    if match is None:
        raise OSError("could not determine the current Windows user SID")
    sid = match.group(1)

    commands = [
        [str(icacls), str(target), "/reset"],
        [str(icacls), str(target), "/inheritance:r"],
        [
            str(icacls), str(target), "/grant:r",
            f"*{sid}:" + ("(OI)(CI)F" if directory else "F"),
        ],
    ]
    for command in commands:
        subprocess.run(command, capture_output=True, text=True, check=True)
    return target
