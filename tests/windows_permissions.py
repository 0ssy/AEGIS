"""Permission assertions that validate POSIX modes and Windows ACLs."""
from __future__ import annotations

import csv
import os
from pathlib import Path
import subprocess
import unittest


def _run(command: list[str]) -> str:
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    stdout, stderr = process.communicate()
    if process.returncode:
        raise subprocess.CalledProcessError(process.returncode, command, output=stdout, stderr=stderr)
    return stdout


def assert_private_path(
    testcase: unittest.TestCase, path: str | Path, *, directory: bool = False
) -> None:
    target = Path(path)
    testcase.assertTrue(target.exists(), f"private path does not exist: {target}")
    if os.name != "nt":
        expected = 0o700 if directory else 0o600
        testcase.assertEqual(target.stat().st_mode & 0o777, expected)
        return

    system_root = Path(os.environ.get("WINDIR", r"C:\Windows"))
    whoami = system_root / "System32" / "whoami.exe"
    rows = list(csv.reader(_run([str(whoami), "/user", "/fo", "csv", "/nh"]).splitlines()))
    testcase.assertTrue(rows and len(rows[0]) >= 2, "could not read current Windows identity")
    account, sid = rows[0][0].strip(), rows[0][1].strip()
    testcase.assertRegex(sid, r"^S-1-\d+(?:-\d+)+$")
    icacls = system_root / "System32" / "icacls.exe"
    acl = _run([str(icacls), str(target)])
    testcase.assertTrue(account in acl or sid in acl, "current user has no explicit ACL entry")
    testcase.assertRegex(acl, r"\(F\)")
    testcase.assertNotRegex(acl, r"(?i)(Everyone|Authenticated Users|BUILTIN\\Users)")
