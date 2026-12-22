"""Two-node HTTPS command routing integration using the AEGIS PKI."""
from datetime import datetime, timedelta, timezone
import tempfile
import threading
from pathlib import Path
import unittest

from cryptography.hazmat.primitives import serialization

from control_plane.artifact_transfer import NodeArtifactReceiver
from control_plane.agent_commands import (
    AcknowledgementStatus,
    AgentCommand,
    AgentCommandInbox,
    AgentOperation,
)
from control_plane.fleet import NodeFleet
from control_plane.node_store import NodeStateStore
from control_plane.node_agent import NodeAgent
from control_plane.nodes import NodeCapabilities
from control_plane.pki import NodeCertificateAuthority, generate_identity_csr
from control_plane.remote_agent_transport import (
    NodeCommandHTTPServer,
    NodeCommandReceiver,
    SQLiteControllerFenceStore,
)
from control_plane.remote_gateway import RemoteNodeEndpoint, RemoteTransportGateway
from control_plane.secure_transport import (
    AgentCredential,
    InMemoryCredentialProvider,
    ReplayGuard,
)
from control_plane.state_store import SQLiteStateRepository


class FakeWorkloadRuntime:
    def __init__(self):
        self.started = []

    def start(self, node_id, workload_id, generation, payload):
        self.started.append((node_id, workload_id, generation, dict(payload)))

    def stop(self, node_id, workload_id, generation):
        return None

    def restart(self, node_id, workload_id, generation):
        return None

    def inspect(self, node_id, workload_id, generation):
        return {"status": "running"}


class FakeArtifactRuntime:
    def __init__(self):
        self.imported = []

    def load_artifact(self, archive_path, expected_image_id, *, max_archive_bytes):
        self.imported.append((archive_path, expected_image_id, max_archive_bytes))
        return expected_image_id


class TestTwoNodeRemoteTransportIntegration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.now = datetime.now(timezone.utc)
        self.lease_until = (self.now + timedelta(minutes=5)).isoformat()
        self.passphrase = b"node-private-key-passphrase"
        self.authority = NodeCertificateAuthority(
            str(self.root / "ca"), passphrase=b"ca-private-key-passphrase"
        )
        self.ca_path = self.root / "ca.pem"
        self.ca_path.write_bytes(self.authority.certificate_pem)

        self.controller_cert, self.controller_key = self._identity_files(
            "controller", "controller-a", "controller"
        )
        self.credentials = InMemoryCredentialProvider()
        self.controller_credential = AgentCredential(
            "controller-a", "controller-key", b"controller-secret-for-tests"
        )
        self.credentials.put(self.controller_credential)

        self.fleet = NodeFleet(NodeStateStore(self.root / "fleet.json"))
        self.node_servers = []
        self.node_threads = []
        self.node_inboxes = {}
        self.node_fences = {}
        self.artifact_runtimes = {}
        self.workload_runtimes = {}
        endpoints = []

        for node_id, cpu_cores, memory_mb in (
            ("node-a", 2, 2048),
            ("node-b", 8, 8192),
        ):
            node_secret = f"{node_id}-independent-node-secret".encode()
            node_credential = AgentCredential(
                node_id, f"{node_id}-key", node_secret
            )
            self.credentials.put(node_credential)
            self.fleet.register(
                node_id=node_id,
                credential_secret=node_secret,
                capabilities=NodeCapabilities(
                    operating_system="linux",
                    architecture="x86_64",
                    cpu_cores=cpu_cores,
                    memory_mb=memory_mb,
                    disk_gb=80,
                    runtimes=("oci",),
                ),
            )
            self.fleet.approve(node_id)
            self.fleet._registry.heartbeat(
                node_id,
                identity_fingerprint=NodeFleet.credential_fingerprint(node_secret),
            )

            cert_path, key_path = self._identity_files(
                "node", node_id, node_id, ip_addresses=("127.0.0.1",)
            )
            inbox = AgentCommandInbox(
                str(self.root / f"{node_id}-inbox.sqlite"),
                local_node_id=node_id,
            )
            fence = SQLiteControllerFenceStore(
                str(self.root / f"{node_id}-fence.sqlite")
            )
            receiver = NodeCommandReceiver(
                node_id=node_id,
                inbox=inbox,
                credentials=self.credentials,
                fence_store=fence,
                replay_guard=ReplayGuard(),
                clock=lambda: self.now,
            )
            artifact_runtime = FakeArtifactRuntime()
            artifact_receiver = NodeArtifactReceiver(
                local_node_id=node_id,
                credentials=self.credentials,
                replay_guard=ReplayGuard(),
                runtime=artifact_runtime,
                storage_dir=str(self.root / f"{node_id}-artifacts"),
                clock=lambda: self.now,
            )
            server = NodeCommandHTTPServer(
                receiver,
                host="127.0.0.1",
                port=0,
                server_cert=str(cert_path),
                server_key=str(key_path),
                client_ca=str(self.ca_path),
                peer_identity_verifier=self.authority.verify_peer_identity,
                artifact_receiver=artifact_receiver,
            )
            thread = threading.Thread(
                target=server.serve_forever,
                name=f"{node_id}-command-server",
                daemon=True,
            )
            thread.start()
            host, port = server.address
            endpoints.append(
                RemoteNodeEndpoint(
                    node_id,
                    f"https://{host}:{port}",
                    str(self.ca_path),
                )
            )
            self.node_servers.append(server)
            self.node_threads.append(thread)
            self.node_inboxes[node_id] = inbox
            self.node_fences[node_id] = fence
            self.artifact_runtimes[node_id] = artifact_runtime
            self.workload_runtimes[node_id] = FakeWorkloadRuntime()

        self.repository = SQLiteStateRepository(str(self.root / "state.sqlite"))
        self.gateway = RemoteTransportGateway(
            repository=self.repository,
            fleet=self.fleet,
            credentials=self.credentials,
            controller_credential=self.controller_credential,
            controller_lease=lambda: (
                "controller-a", 1, self.lease_until
            ),
            data_dir=str(self.root / "gateway"),
            server_cert=str(self.controller_cert),
            server_key=str(self.controller_key),
            node_client_ca=str(self.ca_path),
            controller_client_cert=str(self.controller_cert),
            controller_client_key=str(self.controller_key),
            remote_nodes=tuple(endpoints),
            acknowledgement_host="127.0.0.1",
            acknowledgement_port=0,
            heartbeat_host="127.0.0.1",
            heartbeat_port=0,
            peer_identity_verifier=self.authority.verify_peer_identity,
        )
        self.gateway.start()

    def tearDown(self):
        self.gateway.close()
        for server, thread in zip(self.node_servers, self.node_threads):
            server.shutdown()
            thread.join(timeout=3)
        for inbox in self.node_inboxes.values():
            inbox.close()
        for fence in self.node_fences.values():
            fence.close()
        self.repository.close()
        self.authority.close()
        self.temp.cleanup()

    def _identity_files(self, kind, identity_id, prefix, *, ip_addresses=()):
        encrypted_key, csr = generate_identity_csr(
            kind,
            identity_id,
            passphrase=self.passphrase,
            ip_addresses=ip_addresses,
        )
        certificate = self.authority.issue_from_csr(kind, identity_id, csr)
        private_key = serialization.load_pem_private_key(
            encrypted_key, password=self.passphrase
        )
        key_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        cert_path = self.root / f"{prefix}.crt"
        key_path = self.root / f"{prefix}.key"
        cert_path.write_bytes(certificate)
        key_path.write_bytes(key_pem)
        return cert_path, key_path

    def _command(self, node_id, suffix):
        return AgentCommand(
            target_node_id=node_id,
            workload_id=f"web-{suffix}",
            workload_generation=1,
            operation=AgentOperation.START_WORKLOAD,
            controller_id="controller-a",
            controller_epoch=1,
            idempotency_key=f"idem-{suffix}",
            correlation_id=f"trace-{suffix}",
            issued_at=(self.now - timedelta(seconds=1)).isoformat(),
            deadline=(self.now + timedelta(minutes=2)).isoformat(),
            payload={
                "artifact_id": "sha256:" + "a" * 64,
                "runtime": "oci",
                "scope": "project-a",
            },
            command_id=f"command-{suffix}",
        )

    def test_gateway_routes_signed_commands_to_two_distinct_trusted_nodes(self):
        for node_id in ("node-a", "node-b"):
            remote = self.gateway.inbox_for_node(node_id)
            result = remote.accept(
                self._command(node_id, node_id),
                current_controller_id="controller-a",
                current_controller_epoch=1,
                now=self.now,
            )
            self.assertTrue(result.accepted)
            self.assertFalse(result.duplicate)
            pending = self.node_inboxes[node_id].pending()
            self.assertEqual(len(pending), 1)
            self.assertEqual(pending[0]["node_id"], node_id)

            agent = NodeAgent(
                node_id=node_id,
                inbox=self.node_inboxes[node_id],
                runtime=self.workload_runtimes[node_id],
                current_controller=self.node_fences[node_id].current,
                desired_generation=lambda workload_id: None,
                clock=lambda: self.now,
            )
            results = agent.run_once()
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0].status, AcknowledgementStatus.SUCCEEDED)
            self.assertEqual(
                self.workload_runtimes[node_id].started[0][0], node_id
            )
            self.assertEqual(self.node_inboxes[node_id].pending(), ())

        with self.assertRaises(KeyError):
            self.gateway.inbox_for_node("node-unknown")

    def test_gateway_distributes_signed_oci_artifacts_to_both_nodes(self):
        artifact_id = "sha256:" + "b" * 64
        archive = self.root / "image.tar"
        archive.write_bytes(b"small deterministic OCI archive fixture")
        for node_id in ("node-a", "node-b"):
            receipt = self.gateway.distribute_artifact(
                node_id, artifact_id, str(archive)
            )
            self.assertTrue(receipt.imported)
            self.assertEqual(receipt.node_id, node_id)
            self.assertEqual(receipt.artifact_id, artifact_id)
            self.assertEqual(len(self.artifact_runtimes[node_id].imported), 1)
            self.assertEqual(
                self.artifact_runtimes[node_id].imported[0][1], artifact_id
            )

    def test_gateway_rejects_untrusted_remote_node_before_routing(self):
        self.fleet.revoke("node-b")
        with self.assertRaisesRegex(PermissionError, "not trusted"):
            self.gateway.inbox_for_node("node-b")
        self.assertEqual(self.node_inboxes["node-b"].pending(), ())


if __name__ == "__main__":
    unittest.main()
