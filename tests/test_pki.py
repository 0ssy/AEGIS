import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from control_plane.fleet import NodeFleet
from control_plane.nodes import NodeCapabilities, NodeTrustState
from control_plane.node_store import NodeStateStore
from control_plane.pki import (
    NodeCertificateAuthority, NodeEnrollmentService, PKIError,
    generate_identity_csr,
)


class TestNodePKIEnrollment(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.ca_passphrase = b"local-ca-passphrase-long"
        self.node_passphrase = b"node-private-key-passphrase"
        self.authority = NodeCertificateAuthority(
            str(self.root / "ca"), passphrase=self.ca_passphrase
        )
        self.fleet = NodeFleet(NodeStateStore(self.root / "fleet.json"))
        self.fleet.register(
            node_id="worker-a", credential_secret=b"node-hmac-secret",
            capabilities=NodeCapabilities(
                operating_system="linux", architecture="x86_64",
                cpu_cores=4, memory_mb=4096, disk_gb=100, runtimes=("oci",),
            ),
        )
        self.enrollment = NodeEnrollmentService(
            fleet=self.fleet, authority=self.authority,
            database_path=str(self.root / "enrollment.sqlite"),
        )

    def tearDown(self):
        self.enrollment.close()
        self.authority.close()
        self.temp.cleanup()

    def test_one_time_enrollment_issues_identity_bound_certificate(self):
        token = self.enrollment.issue_bootstrap_token("worker-a")
        private_key, csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase
        )
        certificate_pem = self.enrollment.enroll("worker-a", token, csr)
        self.assertTrue(
            self.authority.verify_identity(certificate_pem, "node", "worker-a")
        )
        cert = x509.load_pem_x509_certificate(certificate_pem)
        self.assertTrue(cert.serial_number > 0)
        self.assertIn(b"ENCRYPTED", private_key)
        self.assertEqual(self.fleet.get("worker-a").trust_state, NodeTrustState.PENDING)
        with self.assertRaisesRegex(PermissionError, "already consumed"):
            self.enrollment.enroll("worker-a", token, csr)

    def test_csr_identity_mismatch_is_rejected(self):
        token = self.enrollment.issue_bootstrap_token("worker-a")
        _, csr = generate_identity_csr(
            "node", "worker-b", passphrase=self.node_passphrase
        )
        with self.assertRaisesRegex(PKIError, "does not match"):
            self.enrollment.enroll("worker-a", token, csr)

    def test_revocation_invalidates_certificate_and_updates_crl(self):
        token = self.enrollment.issue_bootstrap_token("worker-a")
        _, csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase,
            dns_names=("worker-a.internal",),
        )
        certificate_pem = self.enrollment.enroll("worker-a", token, csr)
        cert = x509.load_pem_x509_certificate(certificate_pem)
        self.assertTrue(self.authority.verify_identity(
            certificate_pem, "node", "worker-a"
        ))
        self.authority.revoke(cert.serial_number, reason="compromised")
        self.assertFalse(self.authority.verify_identity(
            certificate_pem, "node", "worker-a"
        ))
        crl = x509.load_pem_x509_crl(self.authority.crl_pem)
        self.assertIsNotNone(crl.get_revoked_certificate_by_serial_number(cert.serial_number))

    def test_certificate_cannot_be_reused_for_another_identity(self):
        token = self.enrollment.issue_bootstrap_token("worker-a")
        _, csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase
        )
        certificate_pem = self.enrollment.enroll("worker-a", token, csr)
        self.assertFalse(
            self.authority.verify_identity(certificate_pem, "node", "worker-b")
        )
        self.assertFalse(
            self.authority.verify_identity(certificate_pem, "controller", "worker-a")
        )

    def test_bootstrap_token_ttl_is_bounded(self):
        with self.assertRaisesRegex(ValueError, "TTL"):
            self.enrollment.issue_bootstrap_token("worker-a", ttl_seconds=10)

    def test_revoked_fleet_node_cannot_obtain_enrollment_token(self):
        self.fleet.revoke("worker-a")
        with self.assertRaises(PermissionError):
            self.enrollment.issue_bootstrap_token("worker-a")

    def test_crl_listener_receives_published_crl_and_can_unregister(self):
        notifications = []
        unregister = self.authority.register_crl_listener(notifications.append)
        self.authority.revoke(987654321, reason="listener-test")
        self.assertEqual(len(notifications), 1)
        self.assertEqual(notifications[0], str(self.authority.crl_path))
        crl = x509.load_pem_x509_crl(Path(notifications[0]).read_bytes())
        self.assertIsNotNone(crl.get_revoked_certificate_by_serial_number(987654321))
        unregister()
        self.authority.revoke(987654322, reason="after-unregister")
        self.assertEqual(len(notifications), 1)

    def test_crl_listener_failure_is_reported_after_crl_is_durable(self):
        calls = []
        def failing_listener(path):
            calls.append(path)
            raise RuntimeError("listener reload failed")
        self.authority.register_crl_listener(failing_listener)
        self.authority.revoke(987654323, reason="listener-failure")
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(self.authority.crl_reload_errors), 1)
        self.assertIn("listener reload failed", str(self.authority.crl_reload_errors[0]))
        crl = x509.load_pem_x509_crl(self.authority.crl_path.read_bytes())
        self.assertIsNotNone(crl.get_revoked_certificate_by_serial_number(987654323))

    def test_ca_key_is_encrypted_and_reloadable(self):
        self.assertIn(b"ENCRYPTED", (self.root / "ca" / "ca-key.pem").read_bytes())
        reloaded = NodeCertificateAuthority(
            str(self.root / "ca"), passphrase=self.ca_passphrase
        )
        self.assertEqual(reloaded.certificate_pem, self.authority.certificate_pem)
        reloaded.close()


    def test_peer_identity_verification_checks_uri_san_and_der_certificate(self):
        token = self.enrollment.issue_bootstrap_token("worker-a")
        _, csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase,
            dns_names=("worker-a.internal",),
        )
        certificate_pem = self.enrollment.enroll("worker-a", token, csr)
        cert = x509.load_pem_x509_certificate(certificate_pem)
        der = cert.public_bytes(serialization.Encoding.DER)
        self.assertTrue(self.authority.verify_peer_identity(der, "node", "worker-a"))
        self.assertFalse(self.authority.verify_peer_identity(der, "controller", "worker-a"))
        self.authority.revoke(cert.serial_number)
        self.assertFalse(self.authority.verify_peer_identity(der, "node", "worker-a"))

    def test_one_time_token_cannot_be_consumed_concurrently(self):
        from concurrent.futures import ThreadPoolExecutor

        token = self.enrollment.issue_bootstrap_token("worker-a")
        _, csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase
        )

        def attempt():
            try:
                return self.enrollment.enroll("worker-a", token, csr)
            except PermissionError:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: attempt(), range(2)))
        self.assertEqual(sum(result is not None for result in results), 1)


    def test_authenticated_certificate_renewal_replaces_peer_certificate_without_token(self):
        token = self.enrollment.issue_bootstrap_token("worker-a")
        _, first_csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase
        )
        old_certificate = self.enrollment.enroll("worker-a", token, first_csr)
        old_serial = x509.load_pem_x509_certificate(old_certificate).serial_number
        _, renewal_csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase,
            dns_names=("worker-a-renewed.internal",),
        )
        replacement = self.enrollment.renew_authenticated_certificate(
            "worker-a", renewal_csr, old_certificate
        )
        self.assertTrue(
            self.authority.verify_identity(replacement, "node", "worker-a")
        )
        self.assertFalse(
            self.authority.verify_identity(old_certificate, "node", "worker-a")
        )
        self.assertTrue(self.authority.is_revoked(old_serial))
        self.assertEqual(
            self.authority.verify_identity(replacement, "node", "worker-a"),
            True,
        )

    def test_failed_renewal_does_not_revoke_current_certificate(self):
        token = self.enrollment.issue_bootstrap_token("worker-a")
        _, csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase
        )
        current = self.enrollment.enroll("worker-a", token, csr)
        _, wrong_csr = generate_identity_csr(
            "node", "worker-b", passphrase=self.node_passphrase
        )
        with self.assertRaisesRegex(PKIError, "does not match"):
            self.enrollment.renew_authenticated_certificate(
                "worker-a", wrong_csr, current
            )
        self.assertTrue(
            self.authority.verify_identity(current, "node", "worker-a")
        )

    def test_concurrent_authenticated_renewal_only_replaces_peer_once(self):
        from concurrent.futures import ThreadPoolExecutor

        token = self.enrollment.issue_bootstrap_token("worker-a")
        _, csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase
        )
        current = self.enrollment.enroll("worker-a", token, csr)
        _, renewal_csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase
        )

        def attempt():
            try:
                return self.enrollment.renew_authenticated_certificate(
                    "worker-a", renewal_csr, current
                )
            except PermissionError:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            replacements = list(pool.map(lambda _: attempt(), range(2)))
        issued = [item for item in replacements if item is not None]
        self.assertEqual(len(issued), 1)
        self.assertTrue(
            self.authority.verify_identity(issued[0], "node", "worker-a")
        )
        self.assertFalse(
            self.authority.verify_identity(current, "node", "worker-a")
        )

    def test_authenticated_certificate_renewal_rejects_wrong_peer_identity(self):
        token = self.enrollment.issue_bootstrap_token("worker-a")
        _, csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase
        )
        certificate = self.enrollment.enroll("worker-a", token, csr)
        _, renewal_csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase
        )
        with self.assertRaisesRegex(PermissionError, "currently valid authenticated"):
            self.enrollment.renew_authenticated_certificate(
                "worker-b", renewal_csr, certificate
            )

    def test_authenticated_certificate_renewal_rejects_revoked_peer(self):
        token = self.enrollment.issue_bootstrap_token("worker-a")
        _, csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase
        )
        certificate = self.enrollment.enroll("worker-a", token, csr)
        self.authority.revoke(
            x509.load_pem_x509_certificate(certificate).serial_number,
            reason="compromised",
        )
        _, renewal_csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase
        )
        with self.assertRaisesRegex(PermissionError, "currently valid authenticated"):
            self.enrollment.renew_authenticated_certificate(
                "worker-a", renewal_csr, certificate
            )

    def test_certificate_rotation_revokes_old_serial_after_issuing_replacement(self):
        first_token = self.enrollment.issue_bootstrap_token("worker-a")
        _, first_csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase
        )
        old_certificate = self.enrollment.enroll(
            "worker-a", first_token, first_csr
        )
        old_serial = x509.load_pem_x509_certificate(old_certificate).serial_number
        second_token = self.enrollment.issue_bootstrap_token("worker-a")
        _, second_csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase,
            dns_names=("worker-a.internal",),
        )
        replacement = self.enrollment.rotate_certificate(
            "worker-a", second_token, second_csr, old_certificate
        )
        self.assertTrue(
            self.authority.verify_identity(replacement, "node", "worker-a")
        )
        self.assertFalse(
            self.authority.verify_identity(old_certificate, "node", "worker-a")
        )
        self.assertTrue(self.authority.is_revoked(old_serial))


    def test_ca_and_leaf_certificates_include_strict_x509_key_identifiers(self):
        ca = x509.load_pem_x509_certificate(self.authority.certificate_pem)
        ca_ski = ca.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        ).value
        ca_aki = ca.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value
        self.assertEqual(ca_aki.key_identifier, ca_ski.digest)

        token = self.enrollment.issue_bootstrap_token("worker-a")
        _, csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase
        )
        leaf = x509.load_pem_x509_certificate(
            self.enrollment.enroll("worker-a", token, csr)
        )
        leaf_aki = leaf.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value
        leaf_ski = leaf.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        ).value
        self.assertEqual(leaf_aki.key_identifier, ca_ski.digest)
        self.assertIsNotNone(leaf_ski.digest)


if __name__ == "__main__":
    unittest.main()
