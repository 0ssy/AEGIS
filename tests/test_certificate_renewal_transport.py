import json
import socket
import ssl
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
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
from control_plane.certificate_renewal_agent import (
    NodeCertificateRenewalAgent, RenewalAgentStatus,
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
        self._unregister_crl_listener = None

    def tearDown(self):
        if self._unregister_crl_listener is not None:
            self._unregister_crl_listener()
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
        )
        self._unregister_crl_listener = self.authority.register_crl_listener(
            lambda crl_path: (
                self.server.reload_client_crl(crl_path),
                self.crl_updates.append(True),
            )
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
        self.assertIsNone(caught.exception.status_code)


    def test_two_nodes_renew_and_recover_after_controller_restart(self):
        node_ids = ("worker-a", "worker-b")
        for node_id in node_ids[1:]:
            self.fleet.register(
                node_id=node_id,
                credential_secret=(node_id + "-hmac-secret").encode(),
                capabilities=NodeCapabilities(
                    operating_system="linux",
                    architecture="x86_64",
                    cpu_cores=4,
                    memory_mb=4096,
                    disk_gb=100,
                    runtimes=("oci",),
                ),
            )

        server_cert, server_key = self._server_identity()
        reload_events = []
        self.server = NodeCertificateRenewalHTTPServer(
            self.enrollment,
            host="127.0.0.1",
            port=0,
            server_cert=server_cert,
            server_key=server_key,
        )
        self._unregister_crl_listener = self.authority.register_crl_listener(
            lambda crl_path: (
                self.server.reload_client_crl(crl_path),
                reload_events.append("controller-crl-reloaded"),
            )
        )
        self.server_thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.server_thread.start()

        old_pairs = {}
        identity_dirs = {}
        agents = {}
        rotated = []
        future_clock = lambda: datetime.now(timezone.utc) + timedelta(days=25)
        for node_id in node_ids:
            passphrase = (node_id + "-private-key-passphrase").encode()
            key_pem, csr_pem = generate_identity_csr(
                "node", node_id, passphrase=passphrase
            )
            token = self.enrollment.issue_bootstrap_token(node_id)
            cert_pem = self.enrollment.enroll(node_id, token, csr_pem)
            identity_dir = self.root / ("identity-" + node_id)
            NodeCertificateRenewalAgent.install_initial_identity(
                str(identity_dir), cert_pem, key_pem
            )
            identity_dirs[node_id] = identity_dir
            old_cert = self.root / (node_id + "-old-cert.pem")
            old_key = self.root / (node_id + "-old-key.pem")
            old_cert.write_bytes(cert_pem)
            old_key.write_bytes(key_pem)
            old_pairs[node_id] = (old_cert, old_key, cert_pem)
            agents[node_id] = NodeCertificateRenewalAgent(
                node_id=node_id,
                identity_dir=str(identity_dir),
                renewal_url=f"https://127.0.0.1:{self.server.address[1]}",
                server_ca=str(self.authority.cert_path),
                key_passphrase=passphrase,
                renew_before_days=10,
                valid_days=30,
                clock=future_clock,
                on_identity_rotated=lambda cert, key, identity=node_id: rotated.append(identity),
            )

        def tls_handshake(certificate_path, private_key_path, passphrase):
            context = ssl.create_default_context(cafile=str(self.authority.cert_path))
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(
                str(certificate_path), str(private_key_path), password=passphrase
            )
            raw = socket.create_connection(("127.0.0.1", self.server.address[1]), timeout=3)
            with context.wrap_socket(raw, server_hostname="localhost"):
                return True

        new_pairs = {}
        for node_id in node_ids:
            previous_context = self.server.server.tls_context
            self.assertEqual(
                agents[node_id].renew_if_due(), RenewalAgentStatus.RENEWED
            )
            self.assertEqual(self.authority.crl_reload_errors, ())
            self.assertIsNot(self.server.server.tls_context, previous_context)
            self.assertEqual(rotated.count(node_id), 1)
            old_cert_path, old_key_path, old_cert_pem = old_pairs[node_id]
            new_cert_path = agents[node_id].certificate_path
            new_key_path = agents[node_id].private_key_path
            new_cert_pem = new_cert_path.read_bytes()
            new_pairs[node_id] = (new_cert_path, new_key_path, new_cert_pem)
            self.assertNotEqual(old_cert_pem, new_cert_pem)
            self.assertFalse(
                self.authority.verify_identity(old_cert_pem, "node", node_id)
            )
            old_serial = x509.load_pem_x509_certificate(old_cert_pem).serial_number
            crl = x509.load_pem_x509_crl(self.authority.crl_pem)
            self.assertIsNotNone(crl.get_revoked_certificate_by_serial_number(old_serial))
            self.assertTrue(
                self.authority.verify_identity(new_cert_pem, "node", node_id)
            )
            passphrase = (node_id + "-private-key-passphrase").encode()
            # The listener has swapped to a new context for this CRL.
            # Old serials are asserted against the persisted CRL and are
            # rejected by a freshly started controller below.
            self.assertTrue(tls_handshake(new_cert_path, new_key_path, passphrase))
            self.assertFalse((identity_dirs[node_id] / "reload-required").exists())

        self.assertEqual(
            reload_events,
            ["controller-crl-reloaded", "controller-crl-reloaded"],
        )

        # Restart the controller CA/enrollment service and renewal listener
        # from the same durable storage, then prove both nodes still use their
        # new identity while both revoked generations remain rejected.
        self.server.shutdown()
        self.server_thread.join(timeout=5)
        self.server = None
        self.server_thread = None
        self._unregister_crl_listener()
        self._unregister_crl_listener = None
        self.enrollment.close()
        self.authority.close()
        self.authority = NodeCertificateAuthority(
            str(self.root / "ca"), passphrase=self.ca_passphrase
        )
        self.enrollment = NodeEnrollmentService(
            fleet=self.fleet,
            authority=self.authority,
            database_path=str(self.root / "enrollment.sqlite"),
        )
        self.server = NodeCertificateRenewalHTTPServer(
            self.enrollment,
            host="127.0.0.1",
            port=0,
            server_cert=server_cert,
            server_key=server_key,
        )
        self._unregister_crl_listener = self.authority.register_crl_listener(
            lambda crl_path: self.server.reload_client_crl(crl_path)
        )
        self.server_thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.server_thread.start()

        for node_id in node_ids:
            passphrase = (node_id + "-private-key-passphrase").encode()
            new_cert_path, new_key_path, new_cert_pem = new_pairs[node_id]
            restarted_agent = NodeCertificateRenewalAgent(
                node_id=node_id,
                identity_dir=str(identity_dirs[node_id]),
                renewal_url=f"https://127.0.0.1:{self.server.address[1]}",
                server_ca=str(self.authority.cert_path),
                key_passphrase=passphrase,
                clock=lambda: datetime.now(timezone.utc),
            )
            self.assertEqual(
                restarted_agent.renew_if_due(), RenewalAgentStatus.NOT_DUE
            )
            self.assertEqual(
                restarted_agent.certificate_path.read_bytes(), new_cert_pem
            )
            self.assertTrue(tls_handshake(new_cert_path, new_key_path, passphrase))
            old_cert_path, old_key_path, old_cert_pem = old_pairs[node_id]
            self.assertFalse(
                self.authority.verify_identity(old_cert_pem, "node", node_id)
            )
            old_client = NodeCertificateRenewalHTTPClient(
                f"https://127.0.0.1:{self.server.address[1]}",
                server_ca=str(self.authority.cert_path),
                client_cert=str(old_cert_path),
                client_key=str(old_key_path),
                client_key_password=passphrase,
            )
            _old_replay_key, old_replay_csr = generate_identity_csr(
                "node", node_id, passphrase=passphrase
            )
            with self.assertRaises(CertificateRenewalTransportError) as caught:
                old_client.renew(node_id, old_replay_csr)
            self.assertIn(caught.exception.status_code, (None, 403))

    def test_reload_client_crl_replaces_listener_context(self):
        server_cert, server_key = self._server_identity()
        server = NodeCertificateRenewalHTTPServer(
            self.enrollment,
            host="127.0.0.1",
            port=0,
            server_cert=server_cert,
            server_key=server_key,
        )
        try:
            previous = server.server.tls_context
            server.reload_client_crl(str(self.authority.crl_path))
            self.assertIsNot(server.server.tls_context, previous)
            self.assertIs(server._tls_context, server.server.tls_context)
            self.assertTrue(
                server.server.tls_context.verify_flags & ssl.VERIFY_CRL_CHECK_LEAF
            )
        finally:
            server.server.server_close()


if __name__ == "__main__":
    unittest.main()
