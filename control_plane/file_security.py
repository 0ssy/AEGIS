"""Cross-platform helpers for protecting files that contain private state.

On POSIX systems private files use mode 0600 and private directories 0700.
On Windows, inherited ACLs are removed and full control is granted to the
current user's SID; directories propagate that grant to children.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess


class FileSecurityError(RuntimeError):
    """A private path could not be restricted to its intended owner."""


def _windows_user_sid() -> str:
    system_root = Path(os.environ.get("WINDIR", r"C:\Windows"))
    whoami = system_root / "System32" / "whoami.exe"
    try:
        result = subprocess.run([str(whoami), "/user", "/fo", "list"], capture_output=True, text=True, check=False)
    except OSError as exc:
        raise FileSecurityError("Unable to run Windows whoami.exe to determine the current user SID") from exc
    if result.returncode:
        raise FileSecurityError(f"Unable to determine current Windows user SID: {result.stderr.strip()}")
    for line in result.stdout.splitlines():
        key, separator, value = line.partition(":")
        if separator and key.strip().lower() == "sid" and re.fullmatch(r"S-1-[0-9-]+", value.strip()):
            return value.strip()
    raise FileSecurityError("Windows whoami output did not contain a valid user SID")


def secure_private_path(path: str | os.PathLike[str], directory: bool = False) -> None:
    """Restrict *path* to the current user, raising if hardening fails.

    Call after creating a path and before writing sensitive content whenever
    possible. Windows uses icacls with inheritance disabled and an explicit
    SID grant; POSIX uses owner-only 0700/0600 permissions.
    """
    target = Path(path)
    if os.name != "nt":
        try:
            os.chmod(target, 0o700 if directory else 0o600)
        except OSError as exc:
            raise FileSecurityError(f"Unable to secure private path {target}: {exc}") from exc
        return
    icacls = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32" / "icacls.exe"
    sid = _windows_user_sid()
    grant = f"*{sid}:" + ("(OI)(CI)F" if directory else "F")
    # Remove inherited entries, strip any pre-existing broad or system-wide
    # grants, then install only this account's explicit full-control ACE.
    remove_sids = [
        "*S-1-1-0",       # Everyone
        "*S-1-5-11",      # Authenticated Users
        "*S-1-5-32-545",  # BUILTIN\\Users
        "*S-1-5-18",      # Local System
        "*S-1-5-32-544",  # BUILTIN\\Administrators
        "*S-1-3-4",       # OWNER RIGHTS
    ]
    commands = [["/inheritance:r"], ["/remove:g", *remove_sids], ["/grant:r", grant]]
    for args in commands:
        try:
            result = subprocess.run([str(icacls), str(target), *args], capture_output=True, text=True, check=False)
        except OSError as exc:
            raise FileSecurityError(f"Unable to apply Windows ACL to {target}: {exc}") from exc
        if result.returncode:
            detail = result.stderr.strip() or result.stdout.strip()
            raise FileSecurityError(f"Unable to apply Windows ACL to {target}: {detail}")
