"""End-to-end bootstrap enrollment over verified HTTPS."""
from datetime import datetime, timezone
import tempfile
import threading
from pathlib import Path
import unittest

from cryptography.hazmat.primitives import serialization

from control_plane.enrollment_transport import (
    NodeEnrollmentError,
    NodeEnrollmentHTTPClient,
    NodeEnrollmentHTTPServer,
)
from control_plane.fleet import NodeFleet
from control_plane.node_store import NodeStateStore
from control_plane.nodes import NodeCapabilities, NodeTrustState
from control_plane.pki import (
    NodeCertificateAuthority,
    NodeEnrollmentService,
    generate_identity_csr,
)


class TestNodeEnrollmentHTTPTransport(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.passphrase = b"node-private-key-passphrase"
        self.authority = NodeCertificateAuthority(
            str(self.root / "ca"), passphrase=b"ca-private-key-passphrase"
        )
        self.fleet = NodeFleet(NodeStateStore(self.root / "fleet.json"))
        self.fleet.register(
            node_id="worker-a",
            credential_secret=b"worker-a-independent-hmac-secret",
            capabilities=NodeCapabilities(
                operating_system="linux",
                architecture="x86_64",
                cpu_cores=4,
                memory_mb=4096,
                disk_gb=100,
                runtimes=("oci",),
            ),
        )
        self.enrollment = NodeEnrollmentService(
            fleet=self.fleet,
            authority=self.authority,
            database_path=str(self.root / "enrollment.sqlite"),
        )
        encrypted_key, csr = generate_identity_csr(
            "controller",
            "enrollment-controller",
            passphrase=self.passphrase,
            ip_addresses=("127.0.0.1",),
        )
        certificate = self.authority.issue_from_csr(
            "controller", "enrollment-controller", csr
        )
        private_key = serialization.load_pem_private_key(
            encrypted_key, password=self.passphrase
        )
        server_key = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        self.server_cert_path = self.root / "enrollment-server.crt"
        self.server_key_path = self.root / "enrollment-server.key"
        self.ca_path = self.root / "ca.pem"
        self.server_cert_path.write_bytes(certificate)
        self.server_key_path.write_bytes(server_key)
        self.ca_path.write_bytes(self.authority.certificate_pem)

        self.server = NodeEnrollmentHTTPServer(
            self.enrollment,
            host="127.0.0.1",
            port=0,
            server_cert=str(self.server_cert_path),
            server_key=str(self.server_key_path),
        )
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()
        host, port = self.server.address
        self.client = NodeEnrollmentHTTPClient(
            f"https://{host}:{port}", server_ca=str(self.ca_path)
        )

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=3)
        self.enrollment.close()
        self.authority.close()
        self.temp.cleanup()

    def test_node_submits_csr_and_receives_identity_certificate_without_private_key_transfer(self):
        private_key, csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.passphrase
        )
        token = self.enrollment.issue_bootstrap_token("worker-a")
        result = self.client.enroll("worker-a", token, csr)

        self.assertEqual(result.node_id, "worker-a")
        self.assertTrue(
            self.authority.verify_identity(
                result.certificate_pem, "node", "worker-a"
            )
        )
        self.assertEqual(result.ca_certificate_pem, self.authority.certificate_pem)
        self.assertIn(b"ENCRYPTED", private_key)
        self.assertNotIn(private_key, result.certificate_pem)
        self.assertEqual(
            self.fleet.get("worker-a").trust_state, NodeTrustState.PENDING
        )

    def test_bootstrap_token_is_one_time_over_http(self):
        _, csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.passphrase
        )
        token = self.enrollment.issue_bootstrap_token("worker-a")
        self.client.enroll("worker-a", token, csr)
        with self.assertRaises(NodeEnrollmentError) as error:
            self.client.enroll("worker-a", token, csr)
        self.assertEqual(error.exception.status_code, 403)

    def test_mismatched_csr_identity_is_rejected_without_approving_node(self):
        _, csr = generate_identity_csr(
            "node", "worker-b", passphrase=self.passphrase
        )
        token = self.enrollment.issue_bootstrap_token("worker-a")
        with self.assertRaises(NodeEnrollmentError) as error:
            self.client.enroll("worker-a", token, csr)
        self.assertEqual(error.exception.status_code, 400)
        self.assertEqual(
            self.fleet.get("worker-a").trust_state, NodeTrustState.PENDING
        )

    def test_invalid_bootstrap_token_is_rejected(self):
        _, csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.passphrase
        )
        with self.assertRaises(NodeEnrollmentError) as error:
            self.client.enroll("worker-a", "not-a-valid-token", csr)
        self.assertEqual(error.exception.status_code, 403)

    def test_client_refuses_plaintext_enrollment_endpoint(self):
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            NodeEnrollmentHTTPClient("http://127.0.0.1:9446", server_ca=str(self.ca_path))


if __name__ == "__main__":
    unittest.main()
