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


    @patch("control_plane.remote_runtime.NodeCertificateRenewalAgent")
    @patch("control_plane.remote_runtime.NodeAgentService")
    @patch("control_plane.remote_runtime.NodeHeartbeatHTTPClient")
    @patch("control_plane.remote_runtime.NodeAcknowledgementHTTPClient")
    @patch("control_plane.remote_runtime.NodeCommandHTTPServer")
    def test_certificate_renewal_is_supervised_and_reloads_live_listener(
        self, server_cls, ack_cls, heartbeat_cls, service_cls, renewal_cls,
    ):
        identity = Path(self.temp.name) / "identity"
        generation = identity / "generations" / "generation-1"
        generation.mkdir(parents=True)
        (generation / "cert.pem").write_text("certificate")
        (generation / "key.pem").write_text("encrypted-key")
        (identity / "current").symlink_to(Path("generations") / "generation-1")
        cert_path = str(identity / "current" / "cert.pem")
        key_path = str(identity / "current" / "key.pem")
        config = dict(self.config)
        config.update({
            "node_client_cert": cert_path,
            "node_client_key": key_path,
            "node_server_cert": cert_path,
            "node_server_key": key_path,
        })
        server_cls.return_value.address = ("0.0.0.0", 9443)
        runtime = RemoteNodeAgentRuntime(
            **config,
            workload_runtime=Mock(),
            certificate_renewal={
                "identity_dir": str(identity),
                "renewal_url": "https://control.example:9447/v1/certificates/renew",
                "key_passphrase": b"test-renewal-passphrase",
                "interval_seconds": 1,
                "max_backoff_seconds": 2,
            },
        )
        try:
            renewal_cls.assert_called_once()
            self.assertIsNotNone(runtime.certificate_renewal_agent)
            with patch("control_plane.remote_runtime.ssl.create_default_context") as context_factory:
                ack_context, heartbeat_context = Mock(), Mock()
                context_factory.side_effect = [ack_context, heartbeat_context]
                runtime._reload_node_tls_identity(cert_path, key_path)
            server_cls.return_value.reload_tls_identity.assert_called_once_with(
                server_cert=cert_path,
                server_key=key_path,
                client_ca=config["controller_client_ca"],
                client_crl=None,
            )
            self.assertIs(ack_cls.return_value.context, ack_context)
            self.assertIs(heartbeat_cls.return_value.context, heartbeat_context)
            ack_context.load_cert_chain.assert_called_once_with(cert_path, key_path)
            heartbeat_context.load_cert_chain.assert_called_once_with(cert_path, key_path)
            runtime.start()
            self.assertEqual(len(runtime._threads), 3)
            self.assertEqual(
                runtime._threads[-1].name,
                "aegis-certificate-renewal-worker-1",
            )
        finally:
            runtime.close()
        renewal_cls.return_value.run_forever.assert_called_once()

if __name__ == "__main__":
    unittest.main()
