"""Executable bootstrap for one local AEGIS control-plane and node."""
from __future__ import annotations

import argparse
import logging
import os
from pathlib import Path
import signal
import threading

from .local_runtime import LocalControlPlaneRuntime


def _environment_config():
    node_id = os.environ.get("AEGIS_NODE_ID", "").strip()
    if not node_id:
        raise ValueError("AEGIS_NODE_ID must identify this local node")
    token = os.environ.get("AEGIS_API_TOKEN", "")
    if len(token) < 32:
        raise ValueError("AEGIS_API_TOKEN must be a high-entropy value of at least 32 characters")
    roots_value = os.environ.get("AEGIS_BUILD_ROOTS", "")
    roots = tuple(
        str(Path(item).expanduser().resolve())
        for item in roots_value.split(os.pathsep) if item.strip()
    )
    if not roots:
        raise ValueError("AEGIS_BUILD_ROOTS must list one or more allowed build-context directories")
    try:
        port = int(os.environ.get("AEGIS_API_PORT", "8765"))
    except ValueError as exc:
        raise ValueError("AEGIS_API_PORT must be an integer") from exc
    configured_data_dir = os.environ.get("AEGIS_DATA_DIR", "").strip()
    if configured_data_dir:
        data_dir = Path(configured_data_dir).expanduser().resolve()
    else:
        try:
            default_data_root = Path.home()
        except RuntimeError:
            # A service or test runner may intentionally have no HOME or
            # USERPROFILE. Keep the fallback deterministic and local.
            default_data_root = Path.cwd()
        data_dir = (default_data_root / ".local" / "share" / "aegis").resolve()
    return {
        "data_dir": str(data_dir),
        "node_id": node_id,
        "build_roots": roots,
        "api_token": token,
        "secret_key": os.environ.get("AEGIS_SECRET_KEY") or None,
        "api_port": port,
        "oci_executable": os.environ.get("AEGIS_OCI_RUNTIME", "docker"),
        "controller_id": os.environ.get("AEGIS_CONTROLLER_ID") or None,
    }


def build_parser():
    parser = argparse.ArgumentParser(
        prog="aegis-server",
        description="Run a single-node local AEGIS control plane and OCI node agent.",
    )
    parser.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        default=os.environ.get("AEGIS_LOG_LEVEL", "INFO").upper(),
    )
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda signum, frame: stop.set())
    runtime = None
    try:
        runtime = LocalControlPlaneRuntime(**_environment_config())
        logging.getLogger("aegis").info(
            "Starting local node %s; API listening on %s:%s",
            runtime.node_id, *runtime.address,
        )
        runtime.start()
        stop.wait()
        return 0
    except Exception as exc:
        logging.getLogger("aegis").exception("AEGIS local runtime failed: %s", exc)
        return 1
    finally:
        if runtime is not None:
            runtime.close()


if __name__ == "__main__":
    raise SystemExit(main())
