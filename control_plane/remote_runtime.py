"""Standalone mTLS node-agent runtime for remote AEGIS execution nodes.

This composes the existing authenticated command receiver, durable inbox,
fenced execution agent, acknowledgement client, heartbeat client, and OCI
runtime into one supervisor-neutral node process.
"""
from __future__ import annotations

from pathlib import Path
import os
import threading
from typing import Any, Callable, Mapping, Optional

from .agent_commands import AgentCommandInbox
from .artifact_transfer import NodeArtifactReceiver
from .docker_ingress_relay import DockerIngressRelayProvider
from .node_agent import DockerCLIAdapter, NodeAgent, NodeAgentService
from .resource_monitor import HostResourceMonitor, collect_resource_usage
from .remote_agent_transport import (
    NodeAcknowledgementHTTPClient,
    NodeCommandHTTPServer,
    NodeCommandReceiver,
    NodeHeartbeatHTTPClient,
    SQLiteControllerFenceStore,
    SQLiteSequenceStore,
)
from .storage import LocalFilesystemVolumeProvider
from .secure_transport import (
    AgentCredential,
    InMemoryCredentialProvider,
    SQLiteReplayGuard,
)


class RemoteNodeRuntimeError(RuntimeError):
    """A remote AEGIS node runtime cannot be started or stopped safely."""


class RemoteNodeAgentRuntime:
    """Compose a remote node's secure command endpoint and local executor.

    The controller HMAC credential authenticates inbound commands. The node
    credential signs outbound heartbeat and terminal-acknowledgement traffic.
    Mutual TLS independently authenticates both transport peers.
    """

    def __init__(
        self,
        *,
        node_id: str,
        data_dir: str,
        controller_id: str,
        controller_key_id: str,
        controller_secret: bytes,
        node_key_id: str,
        node_secret: bytes,
        control_plane_url: Optional[str] = None,
        acknowledgement_url: Optional[str] = None,
        heartbeat_url: Optional[str] = None,
        control_plane_ca: str,
        node_client_cert: str,
        node_client_key: str,
        node_server_cert: str,
        node_server_key: str,
        controller_client_ca: str,
        listen_host: str = "0.0.0.0",
        listen_port: int = 9443,
        oci_executable: str = "docker",
        poll_interval_seconds: float = 2.0,
        heartbeat_interval_seconds: float = 15.0,
        max_artifact_bytes: int = 10 * 1024 * 1024 * 1024,
        capabilities: tuple[str, ...] = ("oci",),
        workload_runtime: Any = None,
        ingress_relay_provider: Any = None,
        ingress_relay_context_path: Optional[str] = None,
        overlay_network_provider: Any = None,
        volume_provider: Any = None,
        storage_keyring: Optional[Mapping[str, bytes]] = None,
        active_storage_key_id: Optional[str] = None,
        require_encrypted_storage: bool = False,
        encryption_verifier: Any = None,
        resource_monitor: Any = None,
        on_error: Optional[Callable[[str, Exception], None]] = None,
        peer_identity_verifier: Optional[Callable[[bytes, str, str], bool]] = None,
        controller_client_crl: Optional[str] = None,
        certificate_renewal_agent: Any = None,
        node_tls_key_password: str | bytes | None = None,
    ):
        required = {
            "node_id": node_id,
            "controller_id": controller_id,
            "controller_key_id": controller_key_id,
            "node_key_id": node_key_id,
            "control_plane_ca": control_plane_ca,
            "node_client_cert": node_client_cert,
            "node_client_key": node_client_key,
            "node_server_cert": node_server_cert,
            "node_server_key": node_server_key,
            "controller_client_ca": controller_client_ca,
            "listen_host": listen_host,
        }
        if any(not isinstance(value, str) or not value.strip() for value in required.values()):
            raise ValueError("all remote-node identity, endpoint, and certificate fields are required")
        acknowledgement_url = acknowledgement_url or control_plane_url
        heartbeat_url = heartbeat_url or control_plane_url
        if (
            not isinstance(acknowledgement_url, str) or not acknowledgement_url.startswith("https://")
            or not isinstance(heartbeat_url, str) or not heartbeat_url.startswith("https://")
        ):
            raise ValueError("acknowledgement_url and heartbeat_url must use HTTPS")
        if not isinstance(controller_secret, bytes) or not controller_secret:
            raise ValueError("controller_secret must be non-empty bytes")
        if not isinstance(node_secret, bytes) or not node_secret:
            raise ValueError("node_secret must be non-empty bytes")
        if not isinstance(listen_port, int) or isinstance(listen_port, bool) or not 0 <= listen_port <= 65535:
            raise ValueError("listen_port must be between 0 and 65535")
        if not isinstance(capabilities, tuple) or any(
            not isinstance(item, str) or not item.strip() for item in capabilities
        ):
            raise ValueError("capabilities must be a tuple of non-empty strings")
        if on_error is not None and not callable(on_error):
            raise ValueError("on_error must be callable")
        if workload_runtime is not None and ingress_relay_provider is not None:
            raise ValueError("ingress_relay_provider cannot be combined with workload_runtime")
        if workload_runtime is not None and ingress_relay_context_path is not None:
            raise ValueError("ingress_relay_context_path cannot be combined with workload_runtime")
        if ingress_relay_provider is not None and ingress_relay_context_path is not None:
            raise ValueError(
                "specify either ingress_relay_provider or ingress_relay_context_path, not both"
            )
        if ingress_relay_context_path is not None and (
            not isinstance(ingress_relay_context_path, str)
            or not ingress_relay_context_path.strip()
        ):
            raise ValueError("ingress_relay_context_path must be a non-empty path")
        if certificate_renewal_agent is not None and (
            getattr(certificate_renewal_agent, "node_id", None) != node_id
            or not callable(getattr(certificate_renewal_agent, "run_forever", None))
            or (
                getattr(certificate_renewal_agent, "on_identity_rotated", None) is not None
                and not callable(certificate_renewal_agent.on_identity_rotated)
            )
        ):
            raise ValueError(
                "certificate_renewal_agent must match node_id and have a reload callback"
            )

        self.node_id = node_id
        self._on_error = on_error
        self.certificate_renewal_agent = certificate_renewal_agent
        self.node_tls_key_password = node_tls_key_password
        self.data_dir = Path(data_dir).expanduser().resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if volume_provider is not None and (
            storage_keyring is not None or active_storage_key_id is not None
            or require_encrypted_storage or encryption_verifier is not None
        ):
            raise ValueError("storage encryption options cannot be combined with an injected volume_provider")
        self._owns_volume_provider = volume_provider is None
        self.volume_provider = (
            volume_provider
            if volume_provider is not None
            else LocalFilesystemVolumeProvider(
                root_dir=str(self.data_dir / "storage"),
                node_id=node_id,
                backup_keyring=storage_keyring,
                active_backup_key_id=active_storage_key_id,
                require_encrypted_storage=require_encrypted_storage,
                encryption_verifier=encryption_verifier,
            )
        )
        self.resource_monitor = resource_monitor or HostResourceMonitor(
            disk_path=str(self.data_dir)
        )
        try:
            os.chmod(self.data_dir, 0o700)
        except OSError:
            pass

        self.inbox = AgentCommandInbox(
            str(self.data_dir / "command-inbox.sqlite"),
            local_node_id=node_id,
        )
        self.fence_store = SQLiteControllerFenceStore(
            str(self.data_dir / "controller-fence.sqlite")
        )
        self.command_replay_guard = SQLiteReplayGuard(
            str(self.data_dir / "command-replay.sqlite")
        )
        self.credentials = InMemoryCredentialProvider()
        self.credentials.put(
            AgentCredential(controller_id, controller_key_id, controller_secret)
        )
        if workload_runtime is None:
            relay_context = ingress_relay_context_path or str(
                Path(__file__).resolve().parent.parent / "deploy" / "ingress-relay"
            )
            relay_provider = ingress_relay_provider or DockerIngressRelayProvider(
                oci_executable, context_path=relay_context,
            )
            self.ingress_relay_provider = relay_provider
            self.workload_runtime = DockerCLIAdapter(
                executable=oci_executable,
                secret_tmp_dir=str(self.data_dir / "tmp"),
                overlay_network_provider=overlay_network_provider,
                volume_provider=self.volume_provider,
                ingress_relay_provider=relay_provider,
            )
        else:
            self.ingress_relay_provider = None
            self.workload_runtime = workload_runtime
        self.artifact_replay_guard = SQLiteReplayGuard(
            str(self.data_dir / "artifact-replay.sqlite")
        )
        self.artifact_receiver = NodeArtifactReceiver(
            local_node_id=node_id,
            credentials=self.credentials,
            replay_guard=self.artifact_replay_guard,
            runtime=self.workload_runtime,
            storage_dir=str(self.data_dir / "artifacts"),
            max_archive_bytes=max_artifact_bytes,
        )
        self.command_receiver = NodeCommandReceiver(
            node_id=node_id,
            inbox=self.inbox,
            credentials=self.credentials,
            fence_store=self.fence_store,
            replay_guard=self.command_replay_guard,
        )
        self.node_credential = AgentCredential(node_id, node_key_id, node_secret)
        self.command_server = NodeCommandHTTPServer(
            self.command_receiver,
            host=listen_host,
            port=listen_port,
            server_cert=node_server_cert,
            server_key=node_server_key,
            server_key_password=node_tls_key_password,
            client_ca=controller_client_ca,
            artifact_receiver=self.artifact_receiver,
            max_artifact_bytes=max_artifact_bytes,
            peer_identity_verifier=peer_identity_verifier,
            client_crl=controller_client_crl,
            backup_provider=self.volume_provider,
            node_credential=self.node_credential,
            max_backup_bytes=max_artifact_bytes,
        )

        self.sequence_store = SQLiteSequenceStore(
            str(self.data_dir / "outbound-sequences.sqlite")
        )
        # Heartbeats and acknowledgements have separate authenticated replay
        # guards at the controller. Keep their outbound sequence lanes separate
        # so a slow heartbeat handshake cannot hold command acknowledgement and
        # command claiming behind one shared network lock.
        self.heartbeat_sequence_store = SQLiteSequenceStore(
            str(self.data_dir / "outbound-heartbeat-sequences.sqlite")
        )
        # Upgrade the heartbeat replay lane above the legacy shared sequence
        # high-water mark so a controller with persisted replay state accepts
        # the first heartbeat after an in-place runtime upgrade.
        self.heartbeat_sequence_store.ensure_at_least(
            node_id, self.sequence_store.current(node_id)
        )
        self.acknowledgement_client = NodeAcknowledgementHTTPClient(
            acknowledgement_url,
            server_ca=control_plane_ca,
            client_cert=node_client_cert,
            client_key=node_client_key,
            client_key_password=node_tls_key_password,
            credential=self.node_credential,
            sequence_store=self.sequence_store,
        )
        self.heartbeat_client = NodeHeartbeatHTTPClient(
            heartbeat_url,
            server_ca=control_plane_ca,
            client_cert=node_client_cert,
            client_key=node_client_key,
            client_key_password=node_tls_key_password,
            credential=self.node_credential,
            sequence_store=self.heartbeat_sequence_store,
        )
        self.agent = NodeAgent(
            node_id=node_id,
            inbox=self.inbox,
            runtime=self.workload_runtime,
            current_controller=self.fence_store.current,
            desired_generation=lambda workload_id: None,
            acknowledgement_sink=self._send_acknowledgement,
        )
        self.agent_service = NodeAgentService(
            agent=self.agent,
            heartbeat_sink=self._send_heartbeat,
            poll_interval_seconds=poll_interval_seconds,
            heartbeat_interval_seconds=heartbeat_interval_seconds,
            capabilities=capabilities,
            health_provider=lambda: {
                "node_agent": "running",
                "runtime": "oci",
                "resource_usage": collect_resource_usage(
                    self.resource_monitor, self.workload_runtime, on_error=on_error
                ),
            },
            on_error=on_error,
            lease_guard=self.fence_store.current,
        )
        if self.certificate_renewal_agent is not None:
            identity_cert = Path(self.certificate_renewal_agent.certificate_path).read_bytes()
            identity_key = Path(self.certificate_renewal_agent.private_key_path).read_bytes()
            if (
                identity_cert != Path(node_client_cert).read_bytes()
                or identity_cert != Path(node_server_cert).read_bytes()
                or identity_key != Path(node_client_key).read_bytes()
                or identity_key != Path(node_server_key).read_bytes()
            ):
                raise ValueError(
                    "renewal agent identity must match the configured node client and server TLS pairs"
                )
            previous_reload = self.certificate_renewal_agent.on_identity_rotated
            def reload_node_identity(certificate_path: str, private_key_path: str):
                # Wait for both outbound channels to leave their old TLS
                # contexts before publishing the replacement client contexts.
                locks = sorted(
                    (self.sequence_store.send_lock,
                     self.heartbeat_sequence_store.send_lock),
                    key=id,
                )
                for lock in locks:
                    lock.acquire()
                try:
                    self.command_server.reload_tls_identity(
                        certificate_path, private_key_path,
                        private_key_password=self.node_tls_key_password,
                    )
                    self.acknowledgement_client.reload_identity(
                        certificate_path, private_key_path,
                        private_key_password=self.node_tls_key_password,
                    )
                    self.heartbeat_client.reload_identity(
                        certificate_path, private_key_path,
                        private_key_password=self.node_tls_key_password,
                    )
                finally:
                    for lock in reversed(locks):
                        lock.release()
                if previous_reload is not None:
                    previous_reload(certificate_path, private_key_path)
            self.certificate_renewal_agent.on_identity_rotated = reload_node_identity

        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._started = False
        self._closed = False
        self._lock = threading.RLock()


    def _send_acknowledgement(self, acknowledgement):
        return self.acknowledgement_client.send(acknowledgement)

    def _run_certificate_renewal(self):
        def report(exc):
            if self._on_error is not None:
                self._on_error("certificate_renewal", exc)
        self.certificate_renewal_agent.run_forever(
            self._stop, on_error=report if self._on_error is not None else None
        )

    def _send_heartbeat(self, heartbeat: NodeHeartbeat):
        receipt = self.heartbeat_client.send(heartbeat)
        controller_id = getattr(receipt, "controller_id", None)
        controller_epoch = getattr(receipt, "controller_epoch", None)
        lease_until = getattr(receipt, "controller_lease_until", None)
        if (
            isinstance(controller_id, str) and controller_id.strip()
            and isinstance(controller_epoch, int) and not isinstance(controller_epoch, bool)
            and isinstance(lease_until, str) and lease_until.strip()
        ):
            self.fence_store.accept(controller_id, controller_epoch, lease_until)
        return receipt

    @property
    def address(self) -> tuple[str, int]:
        host, port = self.command_server.address[:2]
        return str(host), int(port)

    def start(self) -> None:
        with self._lock:
            if self._closed:
                raise RemoteNodeRuntimeError("remote node runtime has already been closed")
            if self._started:
                return
            self._threads = [
                threading.Thread(
                    target=self.command_server.serve_forever,
                    name=f"aegis-command-server-{self.node_id}",
                    daemon=True,
                ),
                threading.Thread(
                    target=self.agent_service.run_forever,
                    args=(self._stop,),
                    name=f"aegis-node-agent-{self.node_id}",
                    daemon=True,
                ),
            ]
            if self.certificate_renewal_agent is not None:
                self._threads.append(threading.Thread(
                    target=self._run_certificate_renewal,
                    name=f"aegis-certificate-renewal-{self.node_id}",
                    daemon=True,
                ))
            started = []
            try:
                for thread in self._threads:
                    thread.start()
                    started.append(thread)
            except Exception:
                self._stop.set()
                try:
                    self.command_server.shutdown()
                except Exception:
                    pass
                for thread in started:
                    thread.join(timeout=10)
                raise
            self._started = True

    def wait(self, stop_event: Optional[threading.Event] = None) -> None:
        self.start()
        event = stop_event or self._stop
        try:
            while not event.wait(0.5):
                if self._stop.is_set():
                    break
        finally:
            self.close()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._stop.set()
            if self._started:
                self.command_server.shutdown()
            else:
                # The HTTP server has bound its socket during construction,
                # even if its serve loop was never started.
                self.command_server.server.server_close()
            for thread in self._threads:
                thread.join(timeout=15)
            alive = [thread.name for thread in self._threads if thread.is_alive()]
            if alive:
                raise RemoteNodeRuntimeError(
                    "remote node workers did not stop cleanly: " + ", ".join(alive)
                )
            if self._owns_volume_provider:
                self.volume_provider.close()
            self.command_replay_guard.close()
            self.artifact_replay_guard.close()
            self.sequence_store.close()
            self.heartbeat_sequence_store.close()
            self.fence_store.close()
            self.inbox.close()
            self._closed = True

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
