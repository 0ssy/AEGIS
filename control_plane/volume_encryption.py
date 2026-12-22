"""Host-filesystem encryption verification for node-local AEGIS storage."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from typing import Callable


class VolumeEncryptionError(RuntimeError):
    """The configured host storage encryption could not be verified."""


class LinuxLUKSEncryptionVerifier:
    """Verify that a storage path resides on an active direct LUKS mapper.

    AEGIS does not format, unlock, or manage the host's encrypted block device.
    The operator owns the LUKS lifecycle and supplies an already-unlocked
    mapper. This verifier fails closed unless findmnt resolves the storage root
    to /dev/mapper/<name> and cryptsetup confirms that mapper is active LUKS.
    """

    _MAPPER = re.compile(r"^/dev/mapper/([A-Za-z0-9_.+-]+)(?:\[.*\])?$")
    _LUKS_TYPE = re.compile(r"^\s*type:\s*LUKS[12]\s*$", re.IGNORECASE | re.MULTILINE)

    def __init__(
        self,
        *,
        findmnt_executable: str = "findmnt",
        cryptsetup_executable: str = "cryptsetup",
        runner: Callable = subprocess.run,
    ):
        for value, label in (
            (findmnt_executable, "findmnt_executable"),
            (cryptsetup_executable, "cryptsetup_executable"),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{label} is required")
        if not callable(runner):
            raise ValueError("runner must be callable")
        self.findmnt_executable = findmnt_executable
        self.cryptsetup_executable = cryptsetup_executable
        self.runner = runner

    def verify(self, path: str | Path) -> bool:
        if not sys.platform.startswith("linux"):
            raise VolumeEncryptionError("LUKS storage verification is supported only on Linux")
        try:
            target = Path(path).resolve(strict=True)
        except OSError as exc:
            raise VolumeEncryptionError("storage root must exist and be accessible") from exc
        try:
            mounted = self.runner(
                [
                    self.findmnt_executable, "--noheadings", "--raw",
                    "--output", "SOURCE", "--target", str(target),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            raise VolumeEncryptionError("findmnt is required to verify encrypted storage") from exc
        if mounted.returncode != 0:
            raise VolumeEncryptionError("could not resolve the storage filesystem mount source")
        source = mounted.stdout.strip()
        match = self._MAPPER.fullmatch(source)
        if match is None:
            return False
        mapper_name = match.group(1)
        try:
            status = self.runner(
                [self.cryptsetup_executable, "status", mapper_name],
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            raise VolumeEncryptionError("cryptsetup is required to verify encrypted storage") from exc
        if status.returncode != 0:
            return False
        first_line = status.stdout.splitlines()[0] if status.stdout.splitlines() else ""
        if " is active " not in f" {first_line} ":
            return False
        return self._LUKS_TYPE.search(status.stdout) is not None
