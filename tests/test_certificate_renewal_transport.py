import json
import ssl
import tempfile
import threading
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from cryptography.x509 import SubjectAlternativeName, UniformResourceIdentifier

from control_plane.fleet import NodeFleet
from control_plane.nodes import NodeCapabilities
from control_plane.node_store import NodeStateStore
from control_plane.pki import (
    NodeCertificateAuthority,
    NodeEnrollmentService,
    generate_identity_csr,
)
from control_plane.certificate_renewal_transport import (
    CertificateRenewalTransportError,
    NodeCertificateRenewalHTTPClient,
    NodeCertificateRenewalHTTPServer,
)


class NodeCertificateRenewalTransportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.ca_passphrase = b"test-ca-passphrase-long-enough"
        self.node_passphrase = b"test-node-passphrase-long-enough"
        self.authority = NodeCertificateAuthority(
            str(self.root / "ca"), passphrase=self.ca_passphrase
        )
        self.fleet = NodeFleet(NodeStateStore(self.root / "fleet.json"))
        self.fleet.register(
            node_id="worker-a",
            credential_secret=b"worker-a-hmac-secret",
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
        self.server_thread = None
        self.server = None

    def tearDown(self):
        if self.server is not None:
            self.server.shutdown()
        if self.server_thread is not None:
            self.server_thread.join(timeout=5)
        self.enrollment.close()
        self.authority.close()
        self.temp.cleanup()

    def _server_identity(self):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "controller-1"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AEGIS"),
        ])
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(subject)
            .add_extension(
                SubjectAlternativeName([
                    UniformResourceIdentifier(
                        NodeCertificateAuthority.identity_uri("controller", "controller-1")
                    ),
                    x509.DNSName("localhost"),
                    x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1")),
                ]),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        certificate = self.authority.issue_from_csr(
            "controller", "controller-1",
            csr.public_bytes(serialization.Encoding.PEM),
        )
        key_path = self.root / "server-key.pem"
        cert_path = self.root / "server-cert.pem"
        key_path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
        cert_path.write_bytes(certificate)
        return str(cert_path), str(key_path)

    def test_mtls_transport_renews_certificate_and_rejects_replay_of_old_peer(self):
        first_key, first_csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase
        )
        token = self.enrollment.issue_bootstrap_token("worker-a")
        first_cert = self.enrollment.enroll("worker-a", token, first_csr)
        node_cert_path = self.root / "node-cert.pem"
        node_key_path = self.root / "node-key.pem"
        node_cert_path.write_bytes(first_cert)
        node_key_path.write_bytes(first_key)
        server_cert, server_key = self._server_identity()

        self.crl_updates = []
        self.server = NodeCertificateRenewalHTTPServer(
            self.enrollment,
            host="127.0.0.1",
            port=0,
            server_cert=server_cert,
            server_key=server_key,
            on_crl_updated=lambda: self.crl_updates.append(True),
        )
        self.server_thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.server_thread.start()
        host, port = self.server.address
        client = NodeCertificateRenewalHTTPClient(
            f"https://127.0.0.1:{port}",
            server_ca=str(self.authority.cert_path),
            client_cert=str(node_cert_path),
            client_key=str(node_key_path),
            client_key_password=self.node_passphrase,
        )
        replacement_key, replacement_csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase
        )
        result = client.renew("worker-a", replacement_csr)
        self.assertEqual(result.node_id, "worker-a")
        self.assertTrue(
            self.authority.verify_identity(
                result.certificate_pem, "node", "worker-a"
            )
        )
        self.assertFalse(
            self.authority.verify_identity(first_cert, "node", "worker-a")
        )
        self.assertIn(b"ENCRYPTED", replacement_key)
        self.assertEqual(self.crl_updates, [True])

        with self.assertRaises(CertificateRenewalTransportError) as caught:
            client.renew("worker-a", replacement_csr)
        self.assertEqual(caught.exception.status_code, 403)


    def test_reload_trust_material_replaces_listener_context(self):
        server_cert, server_key = self._server_identity()
        server = NodeCertificateRenewalHTTPServer(
            self.enrollment,
            host="127.0.0.1",
            port=0,
            server_cert=server_cert,
            server_key=server_key,
        )
        try:
            previous = server._tls_context
            server.reload_trust_material()
            self.assertIsNot(server._tls_context, previous)
            self.assertIs(server.server.socket.context, server._tls_context)
            self.assertTrue(
                server._tls_context.verify_flags & ssl.VERIFY_CRL_CHECK_LEAF
            )
        finally:
            server.server.server_close()


if __name__ == "__main__":
    unittest.main()
