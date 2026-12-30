import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from control_plane.backup_transfer import (
    BackupExportReceipt, BackupImportReceipt, BackupTransferError,
)
from control_plane.fleet import NodeFleet
from control_plane.node_store import NodeStateStore
from control_plane.nodes import NodeCapabilities, NodeTrustState
from control_plane.remote_gateway import (
    RemoteNodeEndpoint, RemoteTransportGateway,
)
from control_plane.pki import NodeCertificateAuthority, NodeEnrollmentService
from control_plane.secure_transport import AgentCredential, InMemoryCredentialProvider


class TestRemoteTransportGateway(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.data_dir = str(Path(self.temp.name) / "gateway")
        self.node_secret = b"remote-node-secret"
        self.controller_secret = b"controller-secret"
        self.credentials = InMemoryCredentialProvider()
        self.credentials.put(AgentCredential("node-a", "node-key", self.node_secret))
        self.fleet = NodeFleet(NodeStateStore(Path(self.temp.name) / "nodes.json"))
        self.fleet.register(
            node_id="node-a",
            credential_secret=self.node_secret,
            capabilities=NodeCapabilities(
                operating_system="linux", cpu_cores=4, memory_mb=4096,
                disk_gb=80, runtimes=("oci",),
            ),
        )
        self.controller_credential = AgentCredential(
            "controller-a", "controller-key", self.controller_secret
        )
        self.endpoint = RemoteNodeEndpoint(
            "node-a", "https://worker-a.example:9443", "/certs/worker-a-ca.pem"
        )
        self._gateways = []

    def tearDown(self):
        for gateway in reversed(self._gateways):
            gateway.close()
        self.temp.cleanup()

    @staticmethod
    def authority_peer_verifier(authority):
        return lambda certificate_der, kind, identity_id: authority.verify_peer_identity(
            certificate_der, kind, identity_id
        )

    def _gateway(
        self, local_inbox_for_node=None, enrollment_service=None,
        controller_lease_provider=None, remote_nodes=None,
        peer_identity_verifier=None,
    ):
        gateway = RemoteTransportGateway(
            repository=object(),
            fleet=self.fleet,
            credentials=self.credentials,
            controller_credential=self.controller_credential,
            controller_lease=lambda: (
                "controller-a", 3, "2026-12-22T12:00:00+00:00"
            ),
            data_dir=self.data_dir,
            server_cert="/certs/control-plane.pem",
            server_key="/certs/control-plane.key",
            node_client_ca="/certs/node-ca.pem",
            controller_client_cert="/certs/controller-client.pem",
            controller_client_key="/certs/controller-client.key",
            remote_nodes=remote_nodes or (self.endpoint,),
            local_inbox_for_node=local_inbox_for_node,
            acknowledgement_host="0.0.0.0",
            acknowledgement_port=9444,
            heartbeat_host="0.0.0.0",
            heartbeat_port=9445,
            enrollment_service=enrollment_service,
            controller_lease_provider=controller_lease_provider,
            peer_identity_verifier=peer_identity_verifier,
        )
        self._gateways.append(gateway)
        return gateway

    @patch("control_plane.remote_gateway.NodeBackupHTTPClient")
    @patch("control_plane.remote_gateway.NodeArtifactHTTPClient")
    @patch("control_plane.remote_gateway.NodeCommandHTTPClient")
    @patch("control_plane.remote_gateway.ControlPlaneHeartbeatHTTPServer")
    @patch("control_plane.remote_gateway.ControlPlaneAcknowledgementHTTPServer")
    def test_replicates_backup_between_two_trusted_online_nodes(
        self, ack_server_cls, heartbeat_server_cls, command_client_cls,
        artifact_client_cls, backup_client_cls,
    ):
        node_b_secret = b"remote-node-b-secret"
        self.credentials.put(AgentCredential("node-b", "node-b-key", node_b_secret))
        self.fleet.register(
            node_id="node-b",
            credential_secret=node_b_secret,
            capabilities=NodeCapabilities(
                operating_system="linux", cpu_cores=4, memory_mb=4096,
                disk_gb=80, runtimes=("oci",),
            ),
        )
        for node_id, secret in (
            ("node-a", self.node_secret), ("node-b", node_b_secret)
        ):
            self.fleet.approve(node_id)
            self.fleet._registry.heartbeat(
                node_id,
                identity_fingerprint=NodeFleet.credential_fingerprint(secret),
            )
        endpoint_b = RemoteNodeEndpoint(
            "node-b", "https://worker-b.example:9443", "/certs/worker-b-ca.pem"
        )
        gateway = self._gateway(remote_nodes=(self.endpoint, endpoint_b))
        source_client = unittest.mock.Mock()
        destination_client = unittest.mock.Mock()
        backup_client_cls.side_effect = [source_client, destination_client]
        archive_bytes = b"encrypted-backup"
        archive_digest = hashlib.sha256(archive_bytes).hexdigest()
        source_receipt = BackupExportReceipt(
            "node-a", "backup-a", "project-a", archive_digest,
            len(archive_bytes), "backup-key"
        )
        destination_receipt = BackupImportReceipt(
            "node-b", "backup-b", "project-a", archive_digest,
            len(archive_bytes), "backup-key", False
        )
        def export(node_id, backup_id, scope, destination):
            self.assertEqual((node_id, backup_id, scope), ("node-a", "backup-a", "project-a"))
            Path(destination).write_bytes(archive_bytes)
            return source_receipt
        def import_backup(node_id, backup_id, scope, archive_path, **kwargs):
            self.assertEqual((node_id, backup_id, scope), ("node-b", "backup-b", "project-a"))
            self.assertEqual(Path(archive_path).read_bytes(), b"encrypted-backup")
            self.assertEqual(kwargs["archive_sha256"], archive_digest)
            self.assertEqual(kwargs["size_bytes"], len(archive_bytes))
            self.assertEqual(kwargs["encryption_key_id"], "backup-key")
            return destination_receipt
        source_client.fetch.side_effect = export
        destination_client.push.side_effect = import_backup
        result = gateway.replicate_remote_backup(
            "node-a", "node-b", "backup-a", "project-a", "backup-b"
        )
        self.assertEqual(result, destination_receipt)
        source_client.fetch.assert_called_once()
        destination_client.push.assert_called_once()
        source_client.fetch.side_effect = None
        source_client.fetch.return_value = BackupExportReceipt(
            "node-a", "backup-a", "project-a", "b" * 64, 17, None
        )
        with self.assertRaisesRegex(BackupTransferError, "requires an encrypted"):
            gateway.replicate_remote_backup(
                "node-a", "node-b", "backup-a", "project-a", "backup-b"
            )
        destination_client.push.assert_called_once()
        gateway.close()

    def test_node_ca_crl_rotation_reloads_gateway_tls_listeners_and_unregisters(self):
        from unittest.mock import Mock, patch

        authority = NodeCertificateAuthority(
            str(Path(self.temp.name) / "ca"),
            passphrase=b"gateway-ca-passphrase-long",
        )
        enrollment = NodeEnrollmentService(
            fleet=self.fleet,
            authority=authority,
            database_path=str(Path(self.temp.name) / "enrollment.sqlite"),
        )
        try:
            with (
                patch("control_plane.remote_gateway.ControlPlaneAcknowledgementHTTPServer") as ack_cls,
                patch("control_plane.remote_gateway.ControlPlaneHeartbeatHTTPServer") as heartbeat_cls,
                patch("control_plane.remote_gateway.NodeEnrollmentHTTPServer"),
                patch("control_plane.remote_gateway.NodeCertificateRenewalHTTPServer") as renewal_cls,
                patch("control_plane.remote_gateway.NodeCommandHTTPClient"),
                patch("control_plane.remote_gateway.NodeArtifactHTTPClient"),
            ):
                gateway = self._gateway(
                    enrollment_service=enrollment,
                    peer_identity_verifier=self.authority_peer_verifier(authority),
                )
                crl_path = str(authority.crl_path)
                self.assertEqual(
                    ack_cls.call_args.kwargs["client_crl"], crl_path
                )
                self.assertEqual(
                    heartbeat_cls.call_args.kwargs["client_crl"], crl_path
                )
                authority.revoke(123456789, reason="gateway-reload-test")
                ack_cls.return_value.reload_client_crl.assert_called_once_with(crl_path)
                heartbeat_cls.return_value.reload_client_crl.assert_called_once_with(crl_path)
                renewal_cls.return_value.reload_client_crl.assert_called_once_with(crl_path)
                gateway.close()
                authority.revoke(123456790, reason="after-gateway-close")
                ack_cls.return_value.reload_client_crl.assert_called_once()
                heartbeat_cls.return_value.reload_client_crl.assert_called_once()
                renewal_cls.return_value.reload_client_crl.assert_called_once()
        finally:
            enrollment.close()
            authority.close()

    @patch("control_plane.remote_gateway.NodeArtifactHTTPClient")
    @patch("control_plane.remote_gateway.NodeCommandHTTPClient")
    @patch("control_plane.remote_gateway.ControlPlaneHeartbeatHTTPServer")
    @patch("control_plane.remote_gateway.ControlPlaneAcknowledgementHTTPServer")
    def test_forwards_controller_lease_provider_to_heartbeat_server(
        self, ack_server_cls, heartbeat_server_cls, command_client_cls,
        artifact_client_cls,
    ):
        provider = lambda node_id: None
        gateway = self._gateway(controller_lease_provider=provider)
        self.assertIs(gateway.controller_lease_provider, provider)
        self.assertIs(
            heartbeat_server_cls.call_args.kwargs["controller_lease_provider"],
            provider,
        )

    @patch("control_plane.remote_gateway.NodeArtifactHTTPClient")
    @patch("control_plane.remote_gateway.NodeCommandHTTPClient")
    @patch("control_plane.remote_gateway.ControlPlaneHeartbeatHTTPServer")
    @patch("control_plane.remote_gateway.ControlPlaneAcknowledgementHTTPServer")
    def test_routes_only_approved_remote_nodes_and_local_fallback(
        self, ack_server_cls, heartbeat_server_cls, command_client_cls, artifact_client_cls,
    ):
        self.fleet.approve("node-a")
        local = object()
        gateway = self._gateway(
            local_inbox_for_node=lambda node_id: local if node_id == "local-a" else None
        )
        remote = gateway.inbox_for_node("node-a")
        self.assertEqual(remote.node_id, "node-a")
        self.assertIs(gateway.inbox_for_node("local-a"), local)
        with self.assertRaises(KeyError):
            gateway.inbox_for_node("unknown")
        command_client_cls.assert_called_once_with(
            self.endpoint.base_url,
            server_ca=self.endpoint.server_ca,
            client_cert="/certs/controller-client.pem",
            client_key="/certs/controller-client.key",
        )
        gateway.close()

    @patch("control_plane.remote_gateway.NodeArtifactHTTPClient")
    @patch("control_plane.remote_gateway.NodeCommandHTTPClient")
    @patch("control_plane.remote_gateway.ControlPlaneHeartbeatHTTPServer")
    @patch("control_plane.remote_gateway.ControlPlaneAcknowledgementHTTPServer")
    def test_pending_remote_node_cannot_receive_commands(
        self, ack_server_cls, heartbeat_server_cls, command_client_cls, artifact_client_cls,
    ):
        gateway = self._gateway()
        self.assertEqual(
            self.fleet.get("node-a").trust_state, NodeTrustState.PENDING
        )
        with self.assertRaises(PermissionError):
            gateway.inbox_for_node("node-a")
        gateway.close()

    @patch("control_plane.remote_gateway.NodeArtifactHTTPClient")
    @patch("control_plane.remote_gateway.NodeCommandHTTPClient")
    @patch("control_plane.remote_gateway.ControlPlaneHeartbeatHTTPServer")
    @patch("control_plane.remote_gateway.ControlPlaneAcknowledgementHTTPServer")
    def test_gateway_start_and_close_are_idempotent(
        self, ack_server_cls, heartbeat_server_cls, command_client_cls, artifact_client_cls,
    ):
        ack_server = ack_server_cls.return_value
        heartbeat_server = heartbeat_server_cls.return_value
        gateway = self._gateway()
        gateway.start()
        gateway.start()
        gateway.close()
        gateway.close()
        ack_server.shutdown.assert_called_once()
        heartbeat_server.shutdown.assert_called_once()

    @patch("control_plane.remote_gateway.NodeCertificateRenewalHTTPServer")
    @patch("control_plane.remote_gateway.NodeEnrollmentHTTPServer")
    @patch("control_plane.remote_gateway.NodeArtifactHTTPClient")
    @patch("control_plane.remote_gateway.NodeCommandHTTPClient")
    @patch("control_plane.remote_gateway.ControlPlaneHeartbeatHTTPServer")
    @patch("control_plane.remote_gateway.ControlPlaneAcknowledgementHTTPServer")
    def test_optional_enrollment_listener_is_supervised_with_remote_gateway(
        self, ack_server_cls, heartbeat_server_cls, command_client_cls,
        artifact_client_cls, enrollment_server_cls, renewal_server_cls,
    ):
        enrollment_server = enrollment_server_cls.return_value
        enrollment_server.address = ("127.0.0.1", 9446)
        renewal_server = renewal_server_cls.return_value
        renewal_server.address = ("0.0.0.0", 9447)
        class FakeAuthority:
            def __init__(self, path):
                self.crl_path = path
            def register_crl_listener(self, listener):
                self.listener = listener
                return lambda: None
        class FakeEnrollment:
            def __init__(self, authority):
                self.authority = authority
        crl_path = Path(self.temp.name) / "node-ca.crl"
        crl_path.write_text("test crl")
        service = FakeEnrollment(FakeAuthority(crl_path))
        gateway = self._gateway(
            enrollment_service=service,
            peer_identity_verifier=lambda certificate, kind, identity: True,
        )
        self.assertEqual(gateway.enrollment_address, ("127.0.0.1", 9446))
        self.assertEqual(gateway.renewal_address, ("0.0.0.0", 9447))
        enrollment_server_cls.assert_called_once_with(
            service,
            host="127.0.0.1",
            port=9446,
            server_cert="/certs/control-plane.pem",
            server_key="/certs/control-plane.key",
        )
        renewal_server_cls.assert_called_once_with(
            service,
            host="0.0.0.0",
            port=9447,
            server_cert="/certs/control-plane.pem",
            server_key="/certs/control-plane.key",
        )
        gateway.start()
        gateway.close()
        enrollment_server.serve_forever.assert_called_once()
        enrollment_server.shutdown.assert_called_once()
        renewal_server.serve_forever.assert_called_once()
        renewal_server.shutdown.assert_called_once()

    def test_endpoint_rejects_plaintext_and_missing_identity(self):
        with self.assertRaises(ValueError):
            RemoteNodeEndpoint("node-a", "http://worker-a:9443", "/ca.pem")
        with self.assertRaises(ValueError):
            RemoteNodeEndpoint("", "https://worker-a:9443", "/ca.pem")


    @patch("control_plane.remote_gateway.NodeBackupHTTPClient")
    @patch("control_plane.remote_gateway.NodeArtifactHTTPClient")
    @patch("control_plane.remote_gateway.NodeCommandHTTPClient")
    @patch("control_plane.remote_gateway.ControlPlaneHeartbeatHTTPServer")
    @patch("control_plane.remote_gateway.ControlPlaneAcknowledgementHTTPServer")
    def test_remote_backup_export_lazily_builds_client_for_trusted_online_node(
        self, ack_server_cls, heartbeat_server_cls, command_client_cls,
        artifact_client_cls, backup_client_cls,
    ):
        self.fleet.approve("node-a")
        fingerprint = NodeFleet.credential_fingerprint(self.node_secret)
        self.fleet._registry.heartbeat(
            "node-a", identity_fingerprint=fingerprint
        )
        gateway = self._gateway()
        receipt = object()
        backup_client_cls.return_value.fetch.return_value = receipt
        result = gateway.export_remote_backup(
            "node-a", "backup-1", "project-a", "/tmp/backup.tar"
        )
        self.assertIs(result, receipt)
        backup_client_cls.assert_called_once_with(
            self.endpoint.base_url,
            server_ca=self.endpoint.server_ca,
            client_cert="/certs/controller-client.pem",
            client_key="/certs/controller-client.key",
            controller_credential=self.controller_credential,
            node_credentials=self.credentials,
            sequence_store=gateway.sequence_store,
        )
        backup_client_cls.return_value.fetch.assert_called_once_with(
            "node-a", "backup-1", "project-a", "/tmp/backup.tar"
        )
        self.assertIs(
            gateway.backup_clients["node-a"], backup_client_cls.return_value
        )
        gateway.close()

    @patch("control_plane.remote_gateway.NodeArtifactHTTPClient")
    @patch("control_plane.remote_gateway.NodeCommandHTTPClient")
    @patch("control_plane.remote_gateway.ControlPlaneHeartbeatHTTPServer")
    @patch("control_plane.remote_gateway.ControlPlaneAcknowledgementHTTPServer")
    def test_artifact_distribution_requires_trusted_online_node(
        self, ack_server_cls, heartbeat_server_cls, command_client_cls,
        artifact_client_cls,
    ):
        self.fleet.approve("node-a")
        gateway = self._gateway()
        artifact_client = artifact_client_cls.return_value
        receipt = type("Receipt", (), {
            "node_id": "node-a", "artifact_id": "sha256:" + "a" * 64,
            "imported": True,
        })()
        artifact_client.send.return_value = receipt
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "image.tar"
            archive.write_bytes(b"archive")
            with self.assertRaises(PermissionError):
                gateway.distribute_artifact(
                    "node-a", "sha256:" + "a" * 64, str(archive)
                )
            fingerprint = NodeFleet.credential_fingerprint(self.node_secret)
            gateway.fleet._registry.heartbeat(
                "node-a", identity_fingerprint=fingerprint
            )
            result = gateway.distribute_artifact(
                "node-a", "sha256:" + "a" * 64, str(archive)
            )
            self.assertIs(result, receipt)
            artifact_client.send.assert_called_once_with(
                "node-a", "sha256:" + "a" * 64, str(archive)
            )
        gateway.close()


if __name__ == "__main__":
    unittest.main()
