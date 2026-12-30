"""Executable bootstrap for one local AEGIS control-plane and node."""
from __future__ import annotations

import argparse
import logging
import os
from pathlib import Path
import signal
import tempfile
import threading

from .local_runtime import LocalControlPlaneRuntime
from .oidc import OIDCVerifier
from .oidc_browser import OIDCAuthorizationCodeFlow, SQLiteOIDCBrowserStore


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
    oidc_values = {
        "issuer": os.environ.get("AEGIS_OIDC_ISSUER", "").strip(),
        "audience": os.environ.get("AEGIS_OIDC_AUDIENCE", "").strip(),
        "jwks_uri": os.environ.get("AEGIS_OIDC_JWKS_URI", "").strip(),
    }
    browser_names = {
        "authorization_endpoint": os.environ.get("AEGIS_OIDC_AUTHORIZATION_ENDPOINT", "").strip(),
        "token_endpoint": os.environ.get("AEGIS_OIDC_TOKEN_ENDPOINT", "").strip(),
        "redirect_uri": os.environ.get("AEGIS_OIDC_REDIRECT_URI", "").strip(),
        "public_origin": os.environ.get("AEGIS_OIDC_PUBLIC_ORIGIN", "").strip(),
    }
    browser_configured = any(browser_names.values())
    oidc_configured = any(oidc_values.values())
    if browser_configured and not oidc_configured:
        raise ValueError("browser OIDC configuration requires the issuer, audience and JWKS settings")
    verifier = None
    browser_flow = None
    browser_store = None
    public_origin = None
    if oidc_configured:
        missing = [key for key, value in oidc_values.items() if not value]
        if missing:
            raise ValueError("OIDC bearer authentication requires AEGIS_OIDC_ISSUER, AEGIS_OIDC_AUDIENCE and AEGIS_OIDC_JWKS_URI")
        require_mfa_value = os.environ.get("AEGIS_OIDC_REQUIRE_MFA", "false").strip().lower()
        if require_mfa_value not in {"true", "false"}:
            raise ValueError("AEGIS_OIDC_REQUIRE_MFA must be true or false")
        acr_values = tuple(value.strip() for value in os.environ.get("AEGIS_OIDC_MFA_ACR_VALUES", "").split(",") if value.strip())
        verifier = OIDCVerifier(
            issuer=oidc_values["issuer"], audience=oidc_values["audience"],
            jwks_uri=oidc_values["jwks_uri"],
            require_mfa=require_mfa_value == "true", mfa_acr_values=acr_values,
        )
        if browser_configured:
            missing = [key for key, value in browser_names.items() if not value]
            if missing:
                raise ValueError("browser OIDC requires AEGIS_OIDC_AUTHORIZATION_ENDPOINT, AEGIS_OIDC_TOKEN_ENDPOINT, AEGIS_OIDC_REDIRECT_URI and AEGIS_OIDC_PUBLIC_ORIGIN")
            data_dir.mkdir(parents=True, exist_ok=True)
            browser_store = SQLiteOIDCBrowserStore(str(data_dir / "oidc-browser.sqlite"))
            browser_flow = OIDCAuthorizationCodeFlow(
                client_id=oidc_values["audience"],
                authorization_endpoint=browser_names["authorization_endpoint"],
                token_endpoint=browser_names["token_endpoint"],
                redirect_uri=browser_names["redirect_uri"],
                verifier=verifier,
                client_secret=os.environ.get("AEGIS_OIDC_CLIENT_SECRET") or None,
                transaction_store=browser_store,
            )
            public_origin = browser_names["public_origin"]
    config = {
        "data_dir": str(data_dir),
        "node_id": node_id,
        "build_roots": roots,
        "api_token": token,
        "secret_key": os.environ.get("AEGIS_SECRET_KEY") or None,
        "api_port": port,
        "oci_executable": os.environ.get("AEGIS_OCI_RUNTIME", "docker"),
        "controller_id": os.environ.get("AEGIS_CONTROLLER_ID") or None,
    }
    if verifier is not None:
        config["oidc_verifier"] = verifier
    if browser_flow is not None:
        config.update({
            "oidc_browser_flow": browser_flow,
            "oidc_browser_store": browser_store,
            "oidc_public_origin": public_origin,
        })
    return config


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
