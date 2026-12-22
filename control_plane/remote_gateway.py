"""Control-plane gateway composition for authenticated remote AEGIS nodes."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import threading
import uuid
from typing import Any, Callable, Mapping, Optional

from .agent_commands import AgentCommand, AgentOperation
from .outbox import OutboxDispatcher

from .artifact_transfer import NodeArtifactHTTPClient
from .backup_transfer import BackupTransferError, NodeBackupHTTPClient
from .enrollment_transport import NodeEnrollmentHTTPServer
from .certificate_renewal_transport import NodeCertificateRenewalHTTPServer
from .fleet import (
    FleetAcknowledgementReceiver, FleetHeartbeatReceiver, NodeFleet,
    NodeFleetMonitor,
)
from .remote_agent_transport import (
    ControlPlaneAcknowledgementHTTPServer,
    ControlPlaneHeartbeatHTTPServer,
    NodeAcknowledgementReceiver,
    NodeCommandHTTPClient,
    NodeHeartbeatReceiver,
    RemoteNodeInbox,
    SQLiteSequenceStore,
)
from .secure_transport import AgentCredential, CredentialProvider, SQLiteReplayGuard


class RemoteGatewayError(RuntimeError):
    """The control-plane remote transport gateway failed."""


@dataclass(frozen=True)
class RemoteNodeEndpoint:
    node_id: str
    base_url: str
    server_ca: str

    def __post_init__(self):
        if not isinstance(self.node_id, str) or not self.node_id.strip():
            raise ValueError("remote endpoint node_id is required")
        if not isinstance(self.base_url, str) or not self.base_url.startswith("https://"):
            raise ValueError("remote node endpoint must use HTTPS")
        if not isinstance(self.server_ca, str) or not self.server_ca.strip():
            raise ValueError("remote node server CA path is required")


class RemoteTransportGateway:
    """Compose controller-side mTLS endpoints and per-node command transports.

    The caller supplies durable control-plane repositories, an approved
    NodeFleet, node credential provider, controller signing credential, and
    a live controller lease callback. The gateway owns HTTP server lifecycle,
    replay/sequence stores, and RemoteNodeInbox routing.
    """

    def __init__(
        self,
        *,
        repository: Any,
        fleet: NodeFleet,
        credentials: CredentialProvider,
        controller_credential: AgentCredential,
        controller_lease: Callable[[], tuple[str, int, str]],
        data_dir: str,
        server_cert: str,
        server_key: str,
        node_client_ca: str,
        controller_client_cert: str,
        controller_client_key: str,
        remote_nodes: tuple[RemoteNodeEndpoint, ...],
        local_inbox_for_node: Optional[Callable[[str], Any]] = None,
        acknowledgement_host: str = "0.0.0.0",
        acknowledgement_port: int = 9444,
        heartbeat_host: str = "0.0.0.0",
        heartbeat_port: int = 9445,
        heartbeat_timeout_seconds: float = 45.0,
        monitor_interval_seconds: float = 5.0,
        on_offline: Optional[Callable[[str], None]] = None,
        on_error: Optional[Callable[[str, Exception], None]] = None,
        peer_identity_verifier: Optional[Callable[[bytes, str, str], bool]] = None,
        node_client_crl: Optional[str] = None,
        enrollment_service: Optional[Any] = None,
        enrollment_host: str = "127.0.0.1",
        enrollment_port: int = 9446,
        renewal_host: str = "0.0.0.0",
        renewal_port: int = 9447,
        controller_lease_provider: Optional[Callable[[str], Any]] = None,
    ):
        required = {
            "server_cert": server_cert,
            "server_key": server_key,
            "node_client_ca": node_client_ca,
            "controller_client_cert": controller_client_cert,
            "controller_client_key": controller_client_key,
            "acknowledgement_host": acknowledgement_host,
            "heartbeat_host": heartbeat_host,
        }
        if any(not isinstance(value, str) or not value.strip() for value in required.values()):
            raise ValueError("gateway certificate and listener configuration is required")
        if not isinstance(controller_credential, AgentCredential):
            raise TypeError("controller_credential must be an AgentCredential")
        if not callable(controller_lease):
            raise ValueError("controller_lease must be callable")
        if local_inbox_for_node is not None and not callable(local_inbox_for_node):
            raise ValueError("local_inbox_for_node must be callable")
        if not isinstance(remote_nodes, tuple) or any(
            not isinstance(item, RemoteNodeEndpoint) for item in remote_nodes
        ):
            raise ValueError("remote_nodes must be a tuple of RemoteNodeEndpoint values")
        identifiers = [item.node_id for item in remote_nodes]
        if len(identifiers) != len(set(identifiers)):
            raise ValueError("remote node IDs must be unique")
        if on_error is not None and not callable(on_error):
            raise ValueError("on_error must be callable")
        enrollment_authority = None
        if enrollment_service is not None:
            if peer_identity_verifier is None or not callable(peer_identity_verifier):
                raise ValueError(
                    "peer_identity_verifier is required when node certificate renewal is enabled"
                )
            enrollment_authority = getattr(enrollment_service, "authority", None)
            if enrollment_authority is None or not callable(
                getattr(enrollment_authority, "register_crl_listener", None)
            ):
                raise ValueError("enrollment_service must expose a NodeCertificateAuthority")
            authority_crl = Path(enrollment_authority.crl_path).resolve()
            if node_client_crl is not None and Path(node_client_crl).resolve() != authority_crl:
                raise ValueError("node_client_crl must match the enrollment authority CRL")
            node_client_crl = str(authority_crl)

        from pathlib import Path
        import os

        self.data_dir = Path(data_dir).expanduser().resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.data_dir, 0o700)
        except OSError:
            pass
        self.repository = repository
        self.fleet = fleet
        self.credentials = credentials
        self.controller_credential = controller_credential
        self.controller_lease = controller_lease
        self.controller_lease_provider = controller_lease_provider
        self.local_inbox_for_node = local_inbox_for_node
        self.on_error = on_error

        self.ack_replay_guard = SQLiteReplayGuard(
            str(self.data_dir / "acknowledgement-replay.sqlite")
        )
        self.heartbeat_replay_guard = SQLiteReplayGuard(
            str(self.data_dir / "heartbeat-replay.sqlite")
        )
        self.sequence_store = SQLiteSequenceStore(
            str(self.data_dir / "remote-command-sequences.sqlite")
        )
        acknowledgement_receiver = NodeAcknowledgementReceiver(
            repository=repository,
            credentials=credentials,
            replay_guard=self.ack_replay_guard,
        )
        heartbeat_receiver = NodeHeartbeatReceiver(
            repository=repository,
            credentials=credentials,
            replay_guard=self.heartbeat_replay_guard,
        )
        self.acknowledgement_receiver = FleetAcknowledgementReceiver(
            fleet=fleet, credentials=credentials, receiver=acknowledgement_receiver,
        )
        self.heartbeat_receiver = FleetHeartbeatReceiver(
            fleet=fleet, credentials=credentials, receiver=heartbeat_receiver,
        )
        self.acknowledgement_server = ControlPlaneAcknowledgementHTTPServer(
            self.acknowledgement_receiver,
            host=acknowledgement_host,
            port=acknowledgement_port,
            server_cert=server_cert,
            server_key=server_key,
            client_ca=node_client_ca,
            peer_identity_verifier=peer_identity_verifier,
            client_crl=node_client_crl,
        )
        self.heartbeat_server = ControlPlaneHeartbeatHTTPServer(
            self.heartbeat_receiver,
            host=heartbeat_host,
            port=heartbeat_port,
            server_cert=server_cert,
            server_key=server_key,
            client_ca=node_client_ca,
            peer_identity_verifier=peer_identity_verifier,
            client_crl=node_client_crl,
            controller_lease_provider=controller_lease_provider,
        )
        self.enrollment_server = (
            NodeEnrollmentHTTPServer(
                enrollment_service,
                host=enrollment_host,
                port=enrollment_port,
                server_cert=server_cert,
                server_key=server_key,
            )
            if enrollment_service is not None else None
        )

        # The bootstrap endpoint remains loopback by default and uses a
        # one-time token. Renewal is a separate mTLS-only endpoint; the TLS
        # peer certificate is taken from the handshake, never request data.
        self.renewal_server = (
            NodeCertificateRenewalHTTPServer(
                enrollment_service,
                host=renewal_host,
                port=renewal_port,
                server_cert=server_cert,
                server_key=server_key,
            )
            if enrollment_service is not None else None
        )

        self._unregister_crl_listener = (
            enrollment_authority.register_crl_listener(self._reload_node_crl_contexts)
            if enrollment_authority is not None else None
        )

        self.remote_inboxes = {}
        self.artifact_clients = {}
        self.backup_clients = {}
        self.remote_endpoints = {endpoint.node_id: endpoint for endpoint in remote_nodes}
        self._backup_client_options = {
            "controller_client_cert": controller_client_cert,
            "controller_client_key": controller_client_key,
        }
        for endpoint in remote_nodes:
            client = NodeCommandHTTPClient(
                endpoint.base_url,
                server_ca=endpoint.server_ca,
                client_cert=controller_client_cert,
                client_key=controller_client_key,
            )
            self.remote_inboxes[endpoint.node_id] = RemoteNodeInbox(
                node_id=endpoint.node_id,
                client=client,
                credential=controller_credential,
                sequence_store=self.sequence_store,
                controller_lease=controller_lease,
            )
            self.artifact_clients[endpoint.node_id] = NodeArtifactHTTPClient(
                endpoint.base_url,
                server_ca=endpoint.server_ca,
                client_cert=controller_client_cert,
                client_key=controller_client_key,
                credential=controller_credential,
                sequence_store=self.sequence_store,
            )

        self.monitor = NodeFleetMonitor(
            fleet,
            heartbeat_timeout_seconds=heartbeat_timeout_seconds,
            interval_seconds=monitor_interval_seconds,
            on_offline=on_offline,
        )
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._started = False
        self._closed = False
        self._lock = threading.RLock()

    @property
    def acknowledgement_address(self) -> tuple[str, int]:
        host, port = self.acknowledgement_server.address[:2]
        return str(host), int(port)

    @property
    def heartbeat_address(self) -> tuple[str, int]:
        host, port = self.heartbeat_server.address[:2]
        return str(host), int(port)

    @property
    def enrollment_address(self) -> Optional[tuple[str, int]]:
        if self.enrollment_server is None:
            return None
        host, port = self.enrollment_server.address[:2]
        return str(host), int(port)

    @property
    def renewal_address(self) -> Optional[tuple[str, int]]:
        if self.renewal_server is None:
            return None
        host, port = self.renewal_server.address[:2]
        return str(host), int(port)

    def inbox_for_node(self, node_id: str):
        remote = self.remote_inboxes.get(node_id)
        if remote is not None:
            record = self.fleet.get(node_id)
            from .nodes import NodeTrustState
            if record.trust_state != NodeTrustState.TRUSTED:
                raise PermissionError("remote node is not trusted by the AEGIS fleet")
            return remote
        if self.local_inbox_for_node is not None:
            local = self.local_inbox_for_node(node_id)
            if local is not None:
                return local
        raise KeyError(f"no command transport is configured for node {node_id!r}")


    def manage_remote_storage(
        self, node_id: str, payload: Mapping[str, Any],
        *, idempotency_key: Optional[str] = None,
    ):
        """Submit an allow-listed storage operation to a trusted online node."""
        from .nodes import NodeHealth, NodeTrustState

        if not isinstance(payload, Mapping):
            raise ValueError("remote storage payload must be an object")
        record = self.fleet.get(node_id)
        if record.trust_state != NodeTrustState.TRUSTED:
            raise PermissionError("remote storage target is not trusted")
        if record.health != NodeHealth.ONLINE:
            raise PermissionError("remote storage target is not online")
        controller_id, epoch, lease_until = self.controller_lease()
        now = datetime.now(timezone.utc)
        parsed_lease = datetime.fromisoformat(lease_until)
        if parsed_lease.tzinfo is None or parsed_lease.astimezone(timezone.utc) <= now:
            raise PermissionError("controller lease is expired or invalid")
        deadline = min(
            parsed_lease.astimezone(timezone.utc),
            now + timedelta(seconds=30),
        )
        resource_id = (
            payload.get("volume_id") or payload.get("snapshot_id")
            or payload.get("backup_id") or payload.get("new_volume_id") or "storage"
        )
        scope = payload.get("scope")
        if not isinstance(scope, str) or not scope.strip():
            raise ValueError("remote storage commands require an explicit project scope")
        if idempotency_key is None:
            idempotency_key = f"storage-{uuid.uuid4()}"
        if (
            not isinstance(idempotency_key, str) or not idempotency_key.strip()
            or len(idempotency_key) > 128
            or any(char not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-" for char in idempotency_key)
        ):
            raise ValueError("idempotency_key must be a safe 1-128 character identifier")

        existing = next((
            item for item in self.repository.outbox_records(scope)
            if item["target_node_id"] == node_id
            and item["idempotency_key"] == idempotency_key
        ), None)
        if existing is not None:
            stored = json.loads(existing["command_json"])
            if (
                stored.get("operation") != AgentOperation.MANAGE_STORAGE.value
                or stored.get("payload") != dict(payload)
                or stored.get("workload_id") != str(resource_id)
            ):
                raise ValueError("Idempotency-Key was already used for a different storage operation")
            if existing["status"] == "DELIVERED":
                return {
                    "node_id": node_id, "command_id": existing["command_id"],
                    "accepted": True, "duplicate": True,
                    "accepted_at": existing["created_at"],
                    "status": "DELIVERED", "node_status": "ACCEPTED",
                    "correlation_id": stored["correlation_id"],
                }
            if existing["status"] != "PENDING":
                raise RemoteGatewayError(
                    "the prior idempotent storage command is not dispatchable: "
                    + str(existing["status"])
                )
            command = AgentCommand(
                target_node_id=stored["target_node_id"],
                workload_id=stored["workload_id"],
                workload_generation=stored["workload_generation"],
                operation=AgentOperation(stored["operation"]),
                controller_id=stored["controller_id"],
                controller_epoch=stored["controller_epoch"],
                idempotency_key=stored["idempotency_key"],
                correlation_id=stored["correlation_id"],
                issued_at=stored["issued_at"],
                deadline=stored["deadline"],
                payload=stored["payload"],
                command_id=stored["command_id"],
                schema_version=stored["schema_version"],
            )
            if command.controller_id != controller_id or command.controller_epoch != epoch:
                return {
                    "node_id": node_id, "command_id": command.command_id,
                    "accepted": False, "duplicate": True,
                    "accepted_at": existing["created_at"],
                    "status": "PENDING", "node_status": "UNKNOWN",
                    "correlation_id": command.correlation_id,
                }
            command_ids = (command.command_id,)
        else:
            command = AgentCommand(
                target_node_id=node_id,
                workload_id=str(resource_id),
                workload_generation=1,
                operation=AgentOperation.MANAGE_STORAGE,
                controller_id=controller_id,
                controller_epoch=epoch,
                idempotency_key=idempotency_key,
                correlation_id=str(uuid.uuid4()),
                issued_at=now.isoformat(),
                deadline=deadline.isoformat(),
                payload=dict(payload),
            )
            revision = self.repository.revisions(scope)
            command_ids = self.repository.enqueue_commands(
                scope,
                expected_desired_revision=revision.desired_revision,
                expected_actual_revision=revision.actual_revision,
                commands=(command,),
                now=now,
            )
        dispatcher = OutboxDispatcher(
            self.repository,
            current_controller=lambda: (controller_id, epoch),
            clock=lambda: now,
        )
        deliveries = dispatcher.dispatch_once(
            f"remote-storage-{node_id}",
            inbox_for_node=self.inbox_for_node,
            command_ids=command_ids,
            limit=1,
        )
        if not deliveries or deliveries[0].status != "DELIVERED":
            detail = deliveries[0].error if deliveries else "remote storage command was not dispatched"
            raise RemoteGatewayError(detail or "remote storage command delivery failed")
        acceptance = deliveries[0].acceptance
        return {
            "node_id": node_id,
            "command_id": command.command_id,
            "accepted": bool(acceptance and acceptance.accepted),
            "duplicate": bool(acceptance and acceptance.duplicate),
            "accepted_at": acceptance.accepted_at if acceptance else now.isoformat(),
            "status": deliveries[0].status,
            "node_status": acceptance.acknowledgement.status.value if acceptance else "UNKNOWN",
            "correlation_id": command.correlation_id,
        }

    def _backup_client_for(self, node_id: str):
        client = self.backup_clients.get(node_id)
        if client is not None:
            return client
        endpoint = self.remote_endpoints.get(node_id)
        if endpoint is None:
            raise KeyError(f"no backup transport is configured for node {node_id!r}")
        client = NodeBackupHTTPClient(
            endpoint.base_url,
            server_ca=endpoint.server_ca,
            client_cert=self._backup_client_options["controller_client_cert"],
            client_key=self._backup_client_options["controller_client_key"],
            controller_credential=self.controller_credential,
            node_credentials=self.credentials,
            sequence_store=self.sequence_store,
        )
        self.backup_clients[node_id] = client
        return client

    def _require_trusted_online_backup_node(self, node_id: str, role: str) -> None:
        from .nodes import NodeHealth, NodeTrustState

        record = self.fleet.get(node_id)
        if record.trust_state != NodeTrustState.TRUSTED:
            raise PermissionError(f"remote backup {role} node is not trusted")
        if record.health != NodeHealth.ONLINE:
            raise PermissionError(f"remote backup {role} node is not online")

    def export_remote_backup(
        self, node_id: str, backup_id: str, scope: str, destination: str,
    ):
        """Fetch and authenticate a backup archive from a trusted online node."""
        self._require_trusted_online_backup_node(node_id, "source")
        client = self._backup_client_for(node_id)
        return client.fetch(node_id, backup_id, scope, destination)

    def replicate_remote_backup(
        self, source_node_id: str, destination_node_id: str,
        backup_id: str, scope: str, destination_backup_id: Optional[str] = None,
    ):
        """Copy a verified encrypted backup between trusted nodes through the controller."""
        if source_node_id == destination_node_id:
            raise ValueError("source and destination nodes must be different")
        self._require_trusted_online_backup_node(source_node_id, "source")
        self._require_trusted_online_backup_node(destination_node_id, "destination")
        destination_backup_id = destination_backup_id or backup_id
        with tempfile.TemporaryDirectory(prefix="aegis-backup-replication-") as directory:
            archive = Path(directory) / "backup.tar"
            source_receipt = self.export_remote_backup(
                source_node_id, backup_id, scope, str(archive)
            )
            if not source_receipt.encryption_key_id:
                raise BackupTransferError(
                    "remote-to-remote backup replication requires an encrypted source archive"
                )
            destination_client = self._backup_client_for(destination_node_id)
            return destination_client.push(
                destination_node_id,
                destination_backup_id,
                scope,
                archive,
                archive_sha256=source_receipt.archive_sha256,
                size_bytes=source_receipt.size_bytes,
                encryption_key_id=source_receipt.encryption_key_id,
            )

    def distribute_artifact(
        self, node_id: str, artifact_id: str, archive_path: str,
    ):
        """Transfer and verify an immutable image on a trusted, online node."""
        client = self.artifact_clients.get(node_id)
        if client is None:
            raise KeyError(f"no artifact transport is configured for node {node_id!r}")
        from .nodes import NodeHealth, NodeTrustState
        record = self.fleet.get(node_id)
        if record.trust_state != NodeTrustState.TRUSTED:
            raise PermissionError("artifact target node is not trusted")
        if record.health != NodeHealth.ONLINE:
            raise PermissionError("artifact target node is not online")
        return client.send(node_id, artifact_id, archive_path)

    def _reload_node_crl_contexts(self, crl_path: str) -> None:
        """Reload every controller listener that authenticates node certificates."""
        listeners = [
            ("acknowledgement", self.acknowledgement_server),
            ("heartbeat", self.heartbeat_server),
        ]
        if self.renewal_server is not None:
            listeners.append(("renewal", self.renewal_server))
        failures = []
        for name, listener in listeners:
            try:
                listener.reload_client_crl(crl_path)
            except Exception as exc:
                failures.append((name, exc))
                self._report(f"pki-crl-reload-{name}", exc)
        if failures:
            raise RemoteGatewayError(
                "one or more gateway TLS listeners failed to reload the current node CRL"
            ) from failures[0][1]

    def _report(self, component: str, exc: Exception) -> None:
        if self.on_error is not None:
            try:
                self.on_error(component, exc)
            except Exception:
                pass

    def _monitor_forever(self) -> None:
        while not self._stop.is_set():
            try:
                self.monitor.run_once()
            except Exception as exc:
                self._report("node-fleet-monitor", exc)
            self._stop.wait(self.monitor.interval_seconds)

    def start(self) -> None:
        with self._lock:
            if self._closed:
                raise RemoteGatewayError("gateway has already been closed")
            if self._started:
                return
            self._threads = [
                threading.Thread(
                    target=self.acknowledgement_server.serve_forever,
                    name="aegis-remote-acknowledgements",
                    daemon=True,
                ),
                threading.Thread(
                    target=self.heartbeat_server.serve_forever,
                    name="aegis-remote-heartbeats",
                    daemon=True,
                ),
                threading.Thread(
                    target=self._monitor_forever,
                    name="aegis-node-fleet-monitor",
                    daemon=True,
                ),
            ]
            if self.enrollment_server is not None:
                self._threads.insert(2, threading.Thread(
                    target=self.enrollment_server.serve_forever,
                    name="aegis-node-enrollment",
                    daemon=True,
                ))
            if self.renewal_server is not None:
                self._threads.insert(3, threading.Thread(
                    target=self.renewal_server.serve_forever,
                    name="aegis-node-certificate-renewal",
                    daemon=True,
                ))
            started = []
            try:
                for thread in self._threads:
                    thread.start()
                    started.append(thread)
            except Exception:
                self._stop.set()
                servers = [self.acknowledgement_server, self.heartbeat_server]
                if self.enrollment_server is not None:
                    servers.append(self.enrollment_server)
                if self.renewal_server is not None:
                    servers.append(self.renewal_server)
                for server in servers:
                    try:
                        server.shutdown()
                    except Exception:
                        pass
                for thread in started:
                    thread.join(timeout=10)
                raise
            self._started = True

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._stop.set()
            if self._unregister_crl_listener is not None:
                self._unregister_crl_listener()
                self._unregister_crl_listener = None
            servers = [self.acknowledgement_server, self.heartbeat_server]
            if self.enrollment_server is not None:
                servers.append(self.enrollment_server)
            if self.renewal_server is not None:
                servers.append(self.renewal_server)
            if self._started:
                for server in servers:
                    server.shutdown()
            else:
                for server in servers:
                    server.server.server_close()
            for thread in self._threads:
                thread.join(timeout=15)
            alive = [thread.name for thread in self._threads if thread.is_alive()]
            if alive:
                raise RemoteGatewayError(
                    "remote gateway workers did not stop cleanly: " + ", ".join(alive)
                )
            self.ack_replay_guard.close()
            self.heartbeat_replay_guard.close()
            self.sequence_store.close()
            self._closed = True

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
