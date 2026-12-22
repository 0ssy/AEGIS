"""End-to-end proof that mTLS certificates are bound to signed AEGIS identities."""
from datetime import datetime, timedelta, timezone
import tempfile
import threading
from pathlib import Path
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from control_plane.agent_commands import AgentCommand, AgentCommandInbox, AgentOperation
from control_plane.pki import NodeCertificateAuthority, generate_identity_csr
from control_plane.remote_agent_transport import (
    NodeCommandHTTPClient,
    NodeCommandHTTPServer,
    NodeCommandReceiver,
    RemoteDeliveryError,
    RemoteNodeInbox,
    SQLiteControllerFenceStore,
    SQLiteSequenceStore,
)
from control_plane.secure_transport import (
    AgentCredential,
    InMemoryCredentialProvider,
    ReplayGuard,
)


class TestPKIMTLSCommandIntegration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.passphrase = b"test-node-private-key-passphrase"
        self.authority = NodeCertificateAuthority(
            str(self.root / "ca"), passphrase=b"test-ca-passphrase-long"
        )
        self.ca_path = self.root / "ca.pem"
        self.ca_path.write_bytes(self.authority.certificate_pem)

        self.node_cert, self.node_key = self._identity_files(
            "node", "node-a", "node", ip_addresses=("127.0.0.1",)
        )
        self.controller_cert, self.controller_key = self._identity_files(
            "controller", "controller-a", "controller"
        )
        self.other_controller_cert, self.other_controller_key = self._identity_files(
            "controller", "controller-b", "other-controller"
        )

        self.credential = AgentCredential(
            "controller-a", "controller-key", b"controller-secret-for-tests"
        )
        self.credentials = InMemoryCredentialProvider()
        self.credentials.put(self.credential)
        self.inbox = AgentCommandInbox(
            str(self.root / "node-inbox.sqlite"), local_node_id="node-a"
        )
        self.fence = SQLiteControllerFenceStore(str(self.root / "fence.sqlite"))
        self.receiver = NodeCommandReceiver(
            node_id="node-a",
            inbox=self.inbox,
            credentials=self.credentials,
            fence_store=self.fence,
            replay_guard=ReplayGuard(),
            clock=lambda: self.now,
        )
        self.now = datetime.now(timezone.utc)
        self.lease_until = (self.now + timedelta(minutes=2)).isoformat()
        self.server = NodeCommandHTTPServer(
            self.receiver,
            host="127.0.0.1",
            port=0,
            server_cert=str(self.node_cert),
            server_key=str(self.node_key),
            client_ca=str(self.ca_path),
            peer_identity_verifier=self.authority.verify_peer_identity,
        )
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()
        self.sequences = SQLiteSequenceStore(str(self.root / "sequences.sqlite"))

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=3)
        self.sequences.close()
        self.fence.close()
        self.inbox.close()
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

    def _remote_inbox(self, cert, key):
        host, port = self.server.address
        client = NodeCommandHTTPClient(
            f"https://{host}:{port}",
            server_ca=str(self.ca_path),
            client_cert=str(cert),
            client_key=str(key),
        )
        return RemoteNodeInbox(
            node_id="node-a",
            client=client,
            credential=self.credential,
            sequence_store=self.sequences,
            controller_lease=lambda: ("controller-a", 1, self.lease_until),
            clock=lambda: self.now,
        )

    def _command(self, suffix):
        return AgentCommand(
            target_node_id="node-a",
            workload_id="web",
            workload_generation=1,
            operation=AgentOperation.START_WORKLOAD,
            controller_id="controller-a",
            controller_epoch=1,
            idempotency_key=f"idem-{suffix}",
            correlation_id=f"trace-{suffix}",
            issued_at=(self.now - timedelta(seconds=1)).isoformat(),
            deadline=(self.now + timedelta(minutes=1)).isoformat(),
            payload={"artifact_id": "sha256:" + "a" * 64, "runtime": "oci"},
            command_id=f"command-{suffix}",
        )

    def test_valid_controller_certificate_and_signed_identity_are_accepted(self):
        remote = self._remote_inbox(self.controller_cert, self.controller_key)
        result = remote.accept(
            self._command("valid"),
            current_controller_id="controller-a",
            current_controller_epoch=1,
            now=self.now,
        )
        self.assertTrue(result.accepted)
        self.assertEqual(len(self.inbox.pending()), 1)

    def test_certificate_for_different_controller_identity_is_rejected(self):
        remote = self._remote_inbox(
            self.other_controller_cert, self.other_controller_key
        )
        with self.assertRaisesRegex(RemoteDeliveryError, "HTTP 403"):
            remote.accept(
                self._command("mismatch"),
                current_controller_id="controller-a",
                current_controller_epoch=1,
                now=self.now,
            )
        self.assertEqual(self.inbox.pending(), ())

    def test_revoked_controller_certificate_is_rejected_at_application_boundary(self):
        self.authority.revoke(
            x509.load_pem_x509_certificate(
                self.controller_cert.read_bytes()
            ).serial_number,
            reason="test-revocation",
        )
        remote = self._remote_inbox(self.controller_cert, self.controller_key)
        with self.assertRaisesRegex(RemoteDeliveryError, "HTTP 403"):
            remote.accept(
                self._command("revoked"),
                current_controller_id="controller-a",
                current_controller_epoch=1,
                now=self.now,
            )
        self.assertEqual(self.inbox.pending(), ())


if __name__ == "__main__":
    unittest.main()
