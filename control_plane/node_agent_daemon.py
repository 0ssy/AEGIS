"""Runnable self-hosted AEGIS node-agent daemon.

Secrets are read from environment variables. The JSON configuration contains
only secret variable names and certificate/database paths, never key material.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
from pathlib import Path
import signal
import threading
from typing import Any, Mapping

from .agent_commands import AgentCommandInbox
from .node_agent import DockerCLIAdapter, NodeAgent
from .node_agent_service import NodeAgentService
from .remote_agent_transport import (
    ControlPlaneAcknowledgementHTTPServer,
    NodeAcknowledgementHTTPClient,
    NodeCommandHTTPServer,
    NodeCommandReceiver,
    NodeHeartbeatHTTPClient,
    SQLiteControllerFenceStore,
    SQLiteSequenceStore,
)
from .secure_transport import (
    AgentCredential, InMemoryCredentialProvider, SQLiteReplayGuard,
)


def load_config(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as stream:
        config = json.load(stream)
    required = {
        "node_id", "listen", "server_tls", "control_plane",
        "controller_credential", "node_credential", "storage",
    }
    missing = sorted(required - set(config))
    if missing:
        raise ValueError(f"node-agent config missing fields: {', '.join(missing)}")
    if not isinstance(config["node_id"], str) or not config["node_id"].strip():
        raise ValueError("node_id must be a non-empty string")
    for section in ("listen", "server_tls", "control_plane", "controller_credential", "node_credential", "storage"):
        if not isinstance(config[section], Mapping):
            raise ValueError(f"{section} must be an object")
    return config


def _secret(env_name: str) -> bytes:
    if not isinstance(env_name, str) or not env_name.strip():
        raise ValueError("secret_env must name an environment variable")
    value = os.environ.get(env_name)
    if value is None:
        raise RuntimeError(f"required secret environment variable {env_name} is not set")
    secret = value.encode("utf-8")
    if len(secret) < 32:
        raise ValueError(f"secret in {env_name} must contain at least 32 bytes")
    return secret


def _prepare_database_path(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("database path is required")
    if value != ":memory:":
        Path(value).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
    return value


def run(config: Mapping[str, Any]) -> None:
    node_id = config["node_id"]
    listen = config["listen"]
    tls = config["server_tls"]
    control = config["control_plane"]
    controller_data = config["controller_credential"]
    node_data = config["node_credential"]
    storage = config["storage"]
    service_config = config.get("service", {})
    runtime_config = config.get("runtime", {})

    inbox = AgentCommandInbox(
        _prepare_database_path(storage["inbox_db"]), local_node_id=node_id
    )
    fence = SQLiteControllerFenceStore(
        _prepare_database_path(storage["controller_fence_db"])
    )
    replay = SQLiteReplayGuard(_prepare_database_path(storage["replay_db"]))
    sequence = SQLiteSequenceStore(_prepare_database_path(storage["sequence_db"]))

    credentials = InMemoryCredentialProvider()
    controller_credential = AgentCredential(
        controller_data["controller_id"], controller_data["key_id"],
        _secret(controller_data["secret_env"]),
    )
    credentials.put(controller_credential)
    node_credential = AgentCredential(
        node_id, node_data["key_id"], _secret(node_data["secret_env"])
    )

    receiver = NodeCommandReceiver(
        node_id=node_id, inbox=inbox, credentials=credentials,
        fence_store=fence, replay_guard=replay,
    )
    command_server = NodeCommandHTTPServer(
        receiver, host=listen.get("host", "0.0.0.0"),
        port=int(listen.get("port", 9443)),
        server_cert=tls["certificate"],
        server_key=tls["private_key"],
        client_ca=tls["client_ca"],
    )

    acknowledgement_client = NodeAcknowledgementHTTPClient(
        control["base_url"],
        server_ca=control["ca_certificate"],
        client_cert=control["client_certificate"],
        client_key=control["client_private_key"],
        credential=node_credential,
        sequence_store=sequence,
        timeout_seconds=float(control.get("timeout_seconds", 10)),
    )
    heartbeat_client = NodeHeartbeatHTTPClient(
        control["base_url"],
        server_ca=control["ca_certificate"],
        client_cert=control["client_certificate"],
        client_key=control["client_private_key"],
        credential=node_credential,
        sequence_store=sequence,
        timeout_seconds=float(control.get("timeout_seconds", 10)),
    )

    agent = NodeAgent(
        node_id=node_id,
        inbox=inbox,
        runtime=DockerCLIAdapter(
            executable=runtime_config.get("docker_executable", "docker")
        ),
        current_controller=fence.current,
        desired_generation=inbox.current_generation,
        acknowledgement_sink=acknowledgement_client.send,
    )
    service = NodeAgentService(
        agent,
        heartbeat_sink=heartbeat_client.send,
        poll_interval_seconds=float(service_config.get("poll_interval_seconds", 1)),
        heartbeat_interval_seconds=float(service_config.get("heartbeat_interval_seconds", 15)),
        capabilities=tuple(service_config.get("capabilities", ["oci"])),
    )

    stop_event = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda _signum, _frame: stop_event.set())

    server_thread = threading.Thread(
        target=command_server.serve_forever,
        name=f"aegis-node-http-{node_id}",
        daemon=True,
    )
    server_thread.start()
    logging.info("AEGIS node agent %s listening on %s:%s", node_id, *command_server.address)
    try:
        service.run_forever(stop_event)
    finally:
        command_server.shutdown()
        server_thread.join(timeout=5)
        sequence.close()
        replay.close()
        fence.close()
        inbox.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the self-hosted AEGIS node agent")
    parser.add_argument("--config", required=True, help="Path to the node-agent JSON configuration")
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    config = load_config(args.config)
    run(config)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
