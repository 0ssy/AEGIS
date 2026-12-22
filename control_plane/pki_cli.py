"""Interactive operator CLI for one-time AEGIS node bootstrap tokens.

The token is emitted once on stdout for delivery over a trusted out-of-band
channel. The CA passphrase is read with getpass and is never accepted as an
argument or written to the enrollment database.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import getpass
import json
from pathlib import Path
import sqlite3
import sys
from typing import Optional, Sequence

from .fleet import NodeFleet
from .node_store import NodeStateStore
from .pki import NodeCertificateAuthority, NodeEnrollmentService, PKIError


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis-pki",
        description="Issue short-lived, one-time node enrollment credentials.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    issue = commands.add_parser(
        "issue-token",
        help="Issue one bootstrap token for a registered, non-revoked node.",
    )
    issue.add_argument("--node-id", required=True)
    issue.add_argument("--fleet-state", required=True)
    issue.add_argument("--pki-dir", required=True)
    issue.add_argument("--enrollment-db", required=True)
    issue.add_argument("--ttl-seconds", type=int, default=900)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parser().parse_args(argv)
    authority = None
    enrollment = None
    try:
        pki_dir = Path(args.pki_dir).expanduser()
        if not (pki_dir / "ca-key.pem").is_file() or not (pki_dir / "ca-cert.pem").is_file():
            raise ValueError(
                "configured CA key and certificate must already exist; refusing to create a new CA"
            )
        passphrase = getpass.getpass("AEGIS CA passphrase: ").encode("utf-8")
        if len(passphrase) < 16:
            raise ValueError("CA passphrase must contain at least 16 bytes")

        authority = NodeCertificateAuthority(str(pki_dir), passphrase=passphrase)
        fleet = NodeFleet(NodeStateStore(args.fleet_state))
        enrollment = NodeEnrollmentService(
            fleet=fleet,
            authority=authority,
            database_path=args.enrollment_db,
        )
        issued_at = datetime.now(timezone.utc)
        token = enrollment.issue_bootstrap_token(
            args.node_id,
            ttl_seconds=args.ttl_seconds,
        )
        result = {
            "node_id": args.node_id,
            "token": token,
            "issued_at": issued_at.isoformat(),
            "expires_at": (issued_at + timedelta(seconds=args.ttl_seconds)).isoformat(),
            "ttl_seconds": args.ttl_seconds,
            "delivery": "out-of-band only",
        }
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, PermissionError, PKIError, sqlite3.Error, EOFError) as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2
    finally:
        if enrollment is not None:
            enrollment.close()
        if authority is not None:
            authority.close()


if __name__ == "__main__":
    raise SystemExit(main())
