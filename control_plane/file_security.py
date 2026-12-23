"""Cross-platform restrictive permissions for private AEGIS files and directories."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess


def _windows_account() -> str:
    username = os.environ.get("USERNAME") or os.environ.get("USER")
    domain = os.environ.get("USERDOMAIN")
    if not username:
        raise OSError("could not determine the current Windows account")
    return f"{domain}\\\\{username}" if domain else username


def _run_icacls(command: list[str]) -> None:
    # Use Popen directly so callers that mock an unrelated subprocess.run
    # operation (for example SFTP transfers) do not intercept ACL changes.
    process = subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    stdout, stderr = process.communicate()
    if process.returncode:
        raise subprocess.CalledProcessError(
            process.returncode, command, output=stdout, stderr=stderr
        )


def secure_private_path(path: str | Path, *, directory: bool = False) -> Path:
    """Restrict a private path to the current account (POSIX mode or Windows ACL)."""
    target = Path(path)
    if target.is_symlink() or not target.exists():
        raise OSError(f"private path must exist and must not be a symlink: {target}")
    if os.name != "nt":
        os.chmod(target, 0o700 if directory else 0o600)
        return target

    icacls = Path(os.environ.get("WINDIR", r"C:\\Windows")) / "System32" / "icacls.exe"
    account = _windows_account()
    _run_icacls([str(icacls), str(target), "/reset"])
    _run_icacls([str(icacls), str(target), "/inheritance:r"])
    permission = "(OI)(CI)F" if directory else "F"
    _run_icacls([str(icacls), str(target), "/grant:r", f"{account}:{permission}"])
    return target
