"""End-to-end remote node runtime, heartbeat, artifact, execution, and ack test."""
from datetime import datetime, timedelta, timezone
import socket
import tempfile
import threading
import time
from pathlib import Path
import unittest
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization

from control_plane.agent_commands import AgentCommand, AgentOperation
from control_plane.fleet import NodeFleet
from control_plane.node_store import NodeStateStore
from control_plane.nodes import NodeCapabilities, NodeHealth
from control_plane.pki import NodeCertificateAuthority, generate_identity_csr
from control_plane.remote_gateway import RemoteNodeEndpoint, RemoteTransportGateway
from control_plane.remote_runtime import RemoteNodeAgentRuntime
from control_plane.secure_transport import AgentCredential, InMemoryCredentialProvider
from control_plane.state_store import SQLiteStateRepository


def unused_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class FakeWorkloadRuntime:
    def __init__(self):
        self.imported = set()
        self.started = []
        self.started_event = threading.Event()

    def load_artifact(self, archive_path, expected_image_id, *, max_archive_bytes):
        self.imported.add(expected_image_id)
        return expected_image_id

    def start(self, node_id, workload_id, generation, payload):
        artifact_id = payload["artifact_id"]
        if artifact_id not in self.imported:
            raise RuntimeError("workload image was not imported before execution")
        self.started.append((node_id, workload_id, generation, dict(payload)))
        self.started_event.set()

    def stop(self, node_id, workload_id, generation):
        return None

    def restart(self, node_id, workload_id, generation):
        return None

    def inspect(self, node_id, workload_id, generation):
        return {"status": "running"}

    def list_managed_workloads(self, node_id):
        return ()


class TestRemoteNodeRuntimeLifecycleIntegration(unittest.TestCase):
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
            "controller", "controller-a", "controller", ip_addresses=("127.0.0.1",)
        )
        self.node_cert, self.node_key = self._identity_files(
            "node", "node-a", "node-a", ip_addresses=("127.0.0.1",)
        )

        self.controller_credential = AgentCredential(
            "controller-a", "controller-key", b"controller-secret-for-tests"
        )
        self.node_credential = AgentCredential(
            "node-a", "node-key", b"node-secret-for-tests"
        )
        self.credentials = InMemoryCredentialProvider()
        self.credentials.put(self.controller_credential)
        self.credentials.put(self.node_credential)

        self.fleet = NodeFleet(NodeStateStore(self.root / "fleet.json"))
        self.fleet.register(
            node_id="node-a",
            credential_secret=self.node_credential.secret,
            capabilities=NodeCapabilities(
                operating_system="linux",
                architecture="x86_64",
                cpu_cores=4,
                memory_mb=4096,
                disk_gb=100,
                runtimes=("oci",),
            ),
        )
        self.fleet.approve("node-a")
        self.fleet._registry.mark_offline("node-a")

        self.repository = SQLiteStateRepository(str(self.root / "state.sqlite"))
        self.errors = []
        self.runtime = FakeWorkloadRuntime()
        self.node_port = unused_port()
        self.ack_port = unused_port()
        self.heartbeat_port = unused_port()

        self.node_runtime = RemoteNodeAgentRuntime(
            node_id="node-a",
            data_dir=str(self.root / "node-a"),
            controller_id="controller-a",
            controller_key_id="controller-key",
            controller_secret=self.controller_credential.secret,
            node_key_id="node-key",
            node_secret=self.node_credential.secret,
            acknowledgement_url=f"https://127.0.0.1:{self.ack_port}",
            heartbeat_url=f"https://127.0.0.1:{self.heartbeat_port}",
            control_plane_ca=str(self.ca_path),
            node_client_cert=str(self.node_cert),
            node_client_key=str(self.node_key),
            node_server_cert=str(self.node_cert),
            node_server_key=str(self.node_key),
            controller_client_ca=str(self.ca_path),
            listen_host="127.0.0.1",
            listen_port=self.node_port,
            poll_interval_seconds=0.05,
            heartbeat_interval_seconds=0.1,
            capabilities=("oci",),
            workload_runtime=self.runtime,
            on_error=lambda component, exc: self.errors.append((component, str(exc))),
            peer_identity_verifier=self.authority.verify_peer_identity,
        )
        self.gateway = RemoteTransportGateway(
            repository=self.repository,
            fleet=self.fleet,
            credentials=self.credentials,
            controller_credential=self.controller_credential,
            controller_lease=lambda: ("controller-a", 1, self.lease_until),
            controller_lease_provider=lambda node_id: SimpleNamespace(
                controller_id="controller-a",
                epoch=1,
                lease_until=self.lease_until,
            ),
            data_dir=str(self.root / "gateway"),
            server_cert=str(self.controller_cert),
            server_key=str(self.controller_key),
            node_client_ca=str(self.ca_path),
            controller_client_cert=str(self.controller_cert),
            controller_client_key=str(self.controller_key),
            remote_nodes=(
                RemoteNodeEndpoint(
                    "node-a",
                    f"https://127.0.0.1:{self.node_port}",
                    str(self.ca_path),
                ),
            ),
            acknowledgement_host="127.0.0.1",
            acknowledgement_port=self.ack_port,
            heartbeat_host="127.0.0.1",
            heartbeat_port=self.heartbeat_port,
            heartbeat_timeout_seconds=10,
            monitor_interval_seconds=0.1,
            on_error=lambda component, exc: self.errors.append((component, str(exc))),
            peer_identity_verifier=self.authority.verify_peer_identity,
        )
        self.gateway.start()
        self.node_runtime.start()

    def tearDown(self):
        self.node_runtime.close()
        self.gateway.close()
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

    def _wait_for(self, predicate, description, timeout=6.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.05)
        self.fail(f"timed out waiting for {description}; observed errors={self.errors!r}")

    def test_remote_node_heartbeats_receives_artifact_executes_and_reports_ack(self):
        self._wait_for(
            lambda: self.fleet.get("node-a").health == NodeHealth.ONLINE,
            "authenticated node heartbeat",
        )
        self.assertEqual(
            self.node_runtime.fence_store.current(), ("controller-a", 1)
        )
        artifact_id = "sha256:" + "c" * 64
        archive = self.root / "artifact.tar"
        archive.write_bytes(b"deterministic OCI archive test fixture")
        receipt = self.gateway.distribute_artifact(
            "node-a", artifact_id, str(archive)
        )
        self.assertTrue(receipt.imported)
        self.assertIn(artifact_id, self.runtime.imported)

        scope = "project-a"
        command = AgentCommand(
            target_node_id="node-a",
            workload_id="web",
            workload_generation=1,
            operation=AgentOperation.START_WORKLOAD,
            controller_id="controller-a",
            controller_epoch=1,
            idempotency_key="remote-runtime-web-1",
            correlation_id="remote-runtime-trace-1",
            issued_at=(self.now - timedelta(seconds=1)).isoformat(),
            deadline=(self.now + timedelta(minutes=2)).isoformat(),
            payload={
                "artifact_id": artifact_id,
                "runtime": "oci",
                "scope": scope,
            },
            command_id="remote-runtime-command-1",
        )
        revision = self.repository.revisions(scope)
        self.repository.enqueue_commands(
            scope,
            expected_desired_revision=revision.desired_revision,
            expected_actual_revision=revision.actual_revision,
            commands=(command,),
            now=self.now,
        )
        remote = self.gateway.inbox_for_node("node-a")
        accepted = remote.accept(
            command,
            current_controller_id="controller-a",
            current_controller_epoch=1,
            now=self.now,
        )
        self.assertTrue(accepted.accepted)

        self.assertTrue(self.runtime.started_event.wait(6))
        self._wait_for(
            lambda: bool(self.repository.agent_acknowledgements(scope)),
            "durable controller acknowledgement",
        )
        self.assertEqual(self.node_runtime.inbox.get(command.command_id)["status"], "SUCCEEDED")
        self.assertEqual(self.node_runtime.inbox.unreported_acknowledgements(), ())
        acknowledgement = self.repository.agent_acknowledgements(scope)[0]
        self.assertEqual(acknowledgement["node_id"], "node-a")
        self.assertEqual(acknowledgement["status"], "SUCCEEDED")
        self.assertTrue(self.repository.node_heartbeats())
        self.assertEqual(self.fleet.get("node-a").health, NodeHealth.ONLINE)
        self.assertEqual(self.errors, [])


    def test_node_runtime_restarts_from_durable_state_and_rejoins_controller(self):
        self._wait_for(
            lambda: self.fleet.get("node-a").health == NodeHealth.ONLINE,
            "node online before restart",
        )
        before = self.node_runtime.fence_store.current()
        self.assertEqual(before, ("controller-a", 1))
        original_data_dir = self.root / "node-a"

        self.node_runtime.close()
        restarted = RemoteNodeAgentRuntime(
            node_id="node-a",
            data_dir=str(original_data_dir),
            controller_id="controller-a",
            controller_key_id="controller-key",
            controller_secret=self.controller_credential.secret,
            node_key_id="node-key",
            node_secret=self.node_credential.secret,
            acknowledgement_url=f"https://127.0.0.1:{self.ack_port}",
            heartbeat_url=f"https://127.0.0.1:{self.heartbeat_port}",
            control_plane_ca=str(self.ca_path),
            node_client_cert=str(self.node_cert),
            node_client_key=str(self.node_key),
            node_server_cert=str(self.node_cert),
            node_server_key=str(self.node_key),
            controller_client_ca=str(self.ca_path),
            listen_host="127.0.0.1",
            listen_port=0,
            poll_interval_seconds=0.05,
            heartbeat_interval_seconds=0.1,
            capabilities=("oci",),
            workload_runtime=self.runtime,
            on_error=lambda component, exc: self.errors.append((component, str(exc))),
            peer_identity_verifier=self.authority.verify_peer_identity,
        )
        self.node_runtime = restarted
        self.assertEqual(restarted.fence_store.current(), before)
        restarted.start()
        self._wait_for(
            lambda: (
                self.fleet.get("node-a").health == NodeHealth.ONLINE
                and restarted.fence_store.current() == before
            ),
            "restarted node authenticated heartbeat and retained controller fence",
        )
        self.assertTrue((original_data_dir / "command-inbox.sqlite").exists())
        self.assertTrue((original_data_dir / "controller-fence.sqlite").exists())


if __name__ == "__main__":
    unittest.main()
