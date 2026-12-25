import tempfile
import unittest
from pathlib import Path
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

from control_plane.remote_runtime import RemoteNodeAgentRuntime, RemoteNodeRuntimeError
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

    @patch("control_plane.remote_runtime.NodeAgentService")
    @patch("control_plane.remote_runtime.NodeHeartbeatHTTPClient")
    @patch("control_plane.remote_runtime.NodeAcknowledgementHTTPClient")
    @patch("control_plane.remote_runtime.NodeCommandHTTPServer")
    def test_supervises_renewal_agent_and_reloads_all_node_tls_contexts(
        self, server_cls, ack_cls, heartbeat_cls, service_cls,
    ):
        server_cls.return_value.address = ("0.0.0.0", 9443)
        identity_dir = Path(self.temp.name) / "identity"
        identity_dir.mkdir()
        cert_path = identity_dir / "cert.pem"
        key_path = identity_dir / "key.pem"
        cert_path.write_bytes(b"initial certificate")
        key_path.write_bytes(b"initial encrypted key")
        config = dict(self.config)
        config.update({
            "node_client_cert": str(cert_path),
            "node_client_key": str(key_path),
            "node_server_cert": str(cert_path),
            "node_server_key": str(key_path),
        })
        class FakeRenewalAgent:
            def __init__(self):
                self.node_id = "worker-1"
                self.certificate_path = cert_path
                self.private_key_path = key_path
                self.on_identity_rotated = Mock()
                self.started = threading.Event()
            def run_forever(self, stop_event, on_error=None):
                self.started.set()
                stop_event.wait()
        import threading
        renewal_agent = FakeRenewalAgent()
        runtime = RemoteNodeAgentRuntime(
            **config,
            workload_runtime=Mock(),
            certificate_renewal_agent=renewal_agent,
            node_tls_key_password=b"node-key-passphrase",
        )
        try:
            acknowledgement_store = ack_cls.call_args.kwargs["sequence_store"]
            heartbeat_store = heartbeat_cls.call_args.kwargs["sequence_store"]
            self.assertIs(runtime.sequence_store, acknowledgement_store)
            self.assertIs(runtime.heartbeat_sequence_store, heartbeat_store)
            self.assertIsNot(acknowledgement_store, heartbeat_store)
            new_cert = identity_dir / "new-cert.pem"
            new_key = identity_dir / "new-key.pem"
            new_cert.write_bytes(b"replacement certificate")
            new_key.write_bytes(b"replacement encrypted key")
            renewal_agent.on_identity_rotated(str(new_cert), str(new_key))
            server_cls.return_value.reload_tls_identity.assert_called_once_with(
                str(new_cert), str(new_key),
                private_key_password=b"node-key-passphrase",
            )
            ack_cls.return_value.reload_identity.assert_called_once_with(
                str(new_cert), str(new_key),
                private_key_password=b"node-key-passphrase",
            )
            heartbeat_cls.return_value.reload_identity.assert_called_once_with(
                str(new_cert), str(new_key),
                private_key_password=b"node-key-passphrase",
            )
            runtime.start()
            self.assertTrue(renewal_agent.started.wait(1))
        finally:
            runtime.close()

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
    def test_new_heartbeat_sequence_lane_migrates_legacy_high_water_mark(
        self, server_cls, ack_cls, heartbeat_cls, service_cls,
    ):
        from control_plane.remote_agent_transport import SQLiteSequenceStore

        Path(self.data_dir).mkdir(parents=True)
        legacy = SQLiteSequenceStore(str(Path(self.data_dir) / "outbound-sequences.sqlite"))
        for _ in range(7):
            legacy.next("worker-1")
        legacy.close()
        server_cls.return_value.address = ("0.0.0.0", 9443)
        runtime = RemoteNodeAgentRuntime(
            **self.config, workload_runtime=Mock()
        )
        try:
            self.assertEqual(runtime.heartbeat_sequence_store.current("worker-1"), 7)
            self.assertEqual(runtime.sequence_store.current("worker-1"), 7)
        finally:
            runtime.close()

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
