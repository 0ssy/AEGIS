import tempfile
import unittest
from pathlib import Path
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

from control_plane.remote_runtime import RemoteNodeAgentRuntime, RemoteNodeRuntimeError
from control_plane.fleet import NodeFleet
from control_plane.nodes import NodeCapabilities
from control_plane.node_store import NodeStateStore
from control_plane.pki import NodeCertificateAuthority, NodeEnrollmentService, generate_identity_csr
from control_plane.remote_agent_transport import HeartbeatReceipt


class TestRemoteNodeAgentRuntime(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.data_dir = str(Path(self.temp.name) / "node-data")
        self.config = {
            "node_id": "worker-1",
            "data_dir": self.data_dir,
            "controller_id": "controller-1",
            "controller_key_id": "controller-key-1",
            "controller_secret": b"controller-secret",
            "node_key_id": "node-key-1",
            "node_secret": b"node-secret",
            "control_plane_url": "https://control.example:9444",
            "control_plane_ca": "/certs/control-ca.pem",
            "node_client_cert": "/certs/node-client.pem",
            "node_client_key": "/certs/node-client.key",
            "node_server_cert": "/certs/node-server.pem",
            "node_server_key": "/certs/node-server.key",
            "controller_client_ca": "/certs/controller-ca.pem",
            "listen_host": "0.0.0.0",
            "listen_port": 9443,
        }

    def tearDown(self):
        self.temp.cleanup()

    @patch("control_plane.remote_runtime.NodeAgentService")
    @patch("control_plane.remote_runtime.NodeHeartbeatHTTPClient")
    @patch("control_plane.remote_runtime.NodeAcknowledgementHTTPClient")
    @patch("control_plane.remote_runtime.NodeCommandHTTPServer")
    def test_storage_encryption_keyring_is_wired_into_default_provider(
        self, server_cls, ack_cls, heartbeat_cls, service_cls,
    ):
        server_cls.return_value.address = ("0.0.0.0", 9443)
        runtime = RemoteNodeAgentRuntime(
            **self.config,
            workload_runtime=Mock(),
            storage_keyring={"node-volume-key": b"n" * 32},
            active_storage_key_id="node-volume-key",
        )
        try:
            self.assertEqual(
                runtime.volume_provider.backup_keyring,
                {"node-volume-key": b"n" * 32},
            )
            self.assertEqual(
                runtime.volume_provider.active_backup_key_id,
                "node-volume-key",
            )
        finally:
            runtime.close()

    @patch("control_plane.remote_runtime.NodeAgentService")
    @patch("control_plane.remote_runtime.NodeHeartbeatHTTPClient")
    @patch("control_plane.remote_runtime.NodeAcknowledgementHTTPClient")
    @patch("control_plane.remote_runtime.NodeCommandHTTPServer")
    def test_required_live_volume_encryption_is_wired_into_remote_runtime(
        self, server_cls, ack_cls, heartbeat_cls, service_cls,
    ):
        server_cls.return_value.address = ("0.0.0.0", 9443)
        verifier = type("Verifier", (), {"verify": lambda self, path: True})()
        runtime = RemoteNodeAgentRuntime(
            **self.config,
            workload_runtime=Mock(),
            require_encrypted_storage=True,
            encryption_verifier=verifier,
        )
        try:
            volume = runtime.volume_provider.provision(
                "project-a", "remote-database", 1024 * 1024
            )
            self.assertTrue(volume.at_rest_encryption_enforced)
        finally:
            runtime.close()

    @patch("control_plane.remote_runtime.NodeAgentService")
    @patch("control_plane.remote_runtime.NodeHeartbeatHTTPClient")
    @patch("control_plane.remote_runtime.NodeAcknowledgementHTTPClient")
    @patch("control_plane.remote_runtime.NodeCommandHTTPServer")
    def test_automatic_certificate_renewal_uses_atomic_shared_node_identity(
        self, server_cls, ack_cls, heartbeat_cls, service_cls,
    ):
        server_cls.return_value.address = ("0.0.0.0", 9443)
        ca = NodeCertificateAuthority(
            str(Path(self.temp.name) / "renewal-ca"),
            passphrase=b"runtime-test-ca-passphrase",
        )
        fleet = NodeFleet(NodeStateStore(Path(self.temp.name) / "renewal-fleet.json"))
        fleet.register(
            node_id="worker-1",
            credential_secret=b"worker-1-renewal-secret",
            capabilities=NodeCapabilities(
                operating_system="linux", architecture="x86_64",
                cpu_cores=4, memory_mb=4096, disk_gb=100, runtimes=("oci",),
            ),
        )
        enrollment = NodeEnrollmentService(
            fleet=fleet, authority=ca,
            database_path=str(Path(self.temp.name) / "renewal-enrollment.sqlite"),
        )
        passphrase = b"remote-runtime-renewal-passphrase"
        private_key, csr = generate_identity_csr(
            "node", "worker-1", passphrase=passphrase
        )
        token = enrollment.issue_bootstrap_token("worker-1")
        certificate = enrollment.enroll("worker-1", token, csr)
        cert_path = Path(self.temp.name) / "node-identity.pem"
        key_path = Path(self.temp.name) / "node-identity-key.pem"
        cert_path.write_bytes(certificate)
        key_path.write_bytes(private_key)
        config = dict(self.config)
        config.update({
            "control_plane_ca": str(ca.cert_path),
            "node_client_cert": str(cert_path),
            "node_client_key": str(key_path),
            "node_server_cert": str(cert_path),
            "node_server_key": str(key_path),
            "certificate_renewal_url": "https://controller.internal:9447",
            "node_identity_passphrase": passphrase,
        })
        runtime = RemoteNodeAgentRuntime(**config, workload_runtime=Mock())
        try:
            self.assertIsNotNone(runtime.certificate_renewal_agent)
            self.assertTrue((Path(self.data_dir) / "identity" / "current").is_symlink())
            self.assertEqual(
                Path(runtime.node_client_cert).read_bytes(), certificate
            )
            self.assertEqual(
                Path(runtime.node_server_cert).read_bytes(), certificate
            )
            server_cls.assert_called_once()
            self.assertEqual(
                server_cls.call_args.kwargs["server_key_password"], passphrase
            )
            self.assertEqual(
                ack_cls.call_args.kwargs["client_key_password"], passphrase
            )
            self.assertEqual(
                heartbeat_cls.call_args.kwargs["client_key_password"], passphrase
            )
            runtime._reload_node_identity(
                runtime.node_client_cert, runtime.node_client_key
            )
            runtime.command_server.reload_tls_credentials.assert_called_once()
            runtime.acknowledgement_client.reload_tls_credentials.assert_called_once()
            runtime.heartbeat_client.reload_tls_credentials.assert_called_once()
        finally:
            runtime.close()
            enrollment.close()
            ca.close()

    @patch("control_plane.remote_runtime.NodeAgentService")
    @patch("control_plane.remote_runtime.NodeHeartbeatHTTPClient")
    @patch("control_plane.remote_runtime.NodeAcknowledgementHTTPClient")
    @patch("control_plane.remote_runtime.NodeCommandHTTPServer")
    def test_composes_fenced_agent_and_mtls_transports(
        self, server_cls, ack_cls, heartbeat_cls, service_cls,
    ):
        server = server_cls.return_value
        server.address = ("0.0.0.0", 9443)
        runtime = RemoteNodeAgentRuntime(
            **self.config, workload_runtime=Mock()
        )
        self.assertEqual(runtime.address, ("0.0.0.0", 9443))
        self.assertEqual(runtime.inbox.local_node_id, "worker-1")
        self.assertIsNotNone(runtime.agent.desired_generation_for_scope)
        self.assertEqual(
            runtime.agent.desired_generation_for_scope("api", "project-a"),
            None,
        )
        server_cls.assert_called_once()
        self.assertIs(
            server_cls.call_args.kwargs["artifact_receiver"],
            runtime.artifact_receiver,
        )
        self.assertIs(runtime.artifact_receiver.runtime, runtime.workload_runtime)
        ack_cls.assert_called_once()
        heartbeat_cls.assert_called_once()
        service_cls.assert_called_once()
        runtime.start()
        runtime.start()
        runtime.close()
        runtime.close()
        server.shutdown.assert_called_once()
        runtime.agent_service.run_forever.assert_called_once()

    def test_rejects_missing_identity_and_credentials(self):
        invalid = dict(self.config)
        invalid["controller_secret"] = b""
        with patch("control_plane.remote_runtime.NodeCommandHTTPServer"):
            with self.assertRaisesRegex(ValueError, "controller_secret"):
                RemoteNodeAgentRuntime(**invalid, workload_runtime=Mock())

    @patch("control_plane.remote_runtime.NodeAgentService")
    @patch("control_plane.remote_runtime.NodeHeartbeatHTTPClient")
    @patch("control_plane.remote_runtime.NodeAcknowledgementHTTPClient")
    @patch("control_plane.remote_runtime.NodeCommandHTTPServer")
    def test_closed_runtime_cannot_be_restarted(
        self, server_cls, ack_cls, heartbeat_cls, service_cls,
    ):
        server = server_cls.return_value
        runtime = RemoteNodeAgentRuntime(**self.config, workload_runtime=Mock())
        runtime.close()
        with self.assertRaises(RemoteNodeRuntimeError):
            runtime.start()
        server.server.server_close.assert_called_once()


    @patch("control_plane.remote_runtime.NodeHeartbeatHTTPClient")
    @patch("control_plane.remote_runtime.NodeAcknowledgementHTTPClient")
    @patch("control_plane.remote_runtime.NodeCommandHTTPServer")
    def test_heartbeat_renews_controller_fence_before_command_poll(
        self, server_cls, ack_cls, heartbeat_cls,
    ):
        server_cls.return_value.address = ("0.0.0.0", 9443)
        lease_until = (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat()
        heartbeat_cls.return_value.send.return_value = HeartbeatReceipt(
            "worker-1", 1, True, False, "controller-1", 7, lease_until
        )
        runtime_impl = Mock()
        errors = []
        runtime = RemoteNodeAgentRuntime(
            **self.config, workload_runtime=runtime_impl,
            on_error=lambda component, exc: errors.append((component, str(exc))),
        )
        try:
            runtime._send_heartbeat(Mock())
            heartbeat_cls.return_value.send.assert_called_once()
            self.assertEqual(errors, [])
            self.assertEqual(runtime.fence_store.current(), ("controller-1", 7))
        finally:
            runtime.close()

    @patch("control_plane.remote_runtime.NodeHeartbeatHTTPClient")
    @patch("control_plane.remote_runtime.NodeAcknowledgementHTTPClient")
    @patch("control_plane.remote_runtime.NodeCommandHTTPServer")
    def test_missing_controller_lease_blocks_commands_without_stopping_workloads(
        self, server_cls, ack_cls, heartbeat_cls,
    ):
        server_cls.return_value.address = ("0.0.0.0", 9443)
        heartbeat_cls.return_value.send.return_value = HeartbeatReceipt(
            "worker-1", 1, True, False
        )
        runtime_impl = Mock()
        runtime = RemoteNodeAgentRuntime(
            **self.config, workload_runtime=runtime_impl
        )
        try:
            runtime.agent.run_once = Mock(wraps=runtime.agent.run_once)
            runtime.agent_service.tick()
            runtime.agent.run_once.assert_not_called()
            runtime_impl.stop.assert_not_called()
            self.assertTrue(runtime.agent_service.is_fenced)
            with self.assertRaises(PermissionError):
                runtime.fence_store.current()
        finally:
            runtime.close()


if __name__ == "__main__":
    unittest.main()
