"""Platform-aware assertions for owner-only private paths."""
import os
from pathlib import Path
import subprocess
import unittest


def assert_private_path(test: unittest.TestCase, path, *, directory=False):
    path = Path(path)
    if os.name != "nt":
        test.assertEqual(path.stat().st_mode & 0o777, 0o700 if directory else 0o600)
        return
    root = Path(os.environ.get("WINDIR", r"C:\Windows"))
    whoami = subprocess.run([str(root / "System32" / "whoami.exe"), "/user", "/fo", "list"], capture_output=True, text=True, check=True)
    account = next(line.split(":", 1)[1].strip() for line in whoami.stdout.splitlines() if line.strip().lower().startswith("user name:"))
    acl = subprocess.run([str(root / "System32" / "icacls.exe"), str(path)], capture_output=True, text=True, check=True).stdout
    test.assertTrue(account.lower() in acl.lower() or "owner rights:" in acl.lower(), acl)
    test.assertNotRegex(acl, r"(?i)\b(?:Everyone|Authenticated Users|BUILTIN\\Users)\b")
    if directory:
        test.assertIn("(oi)(ci)", acl.lower())
