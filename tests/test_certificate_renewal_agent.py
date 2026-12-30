import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from types import SimpleNamespace

from control_plane.certificate_renewal_agent import (
    NodeCertificateRenewalAgent,
    RenewalAgentStatus,
)
from control_plane.fleet import NodeFleet
from control_plane.nodes import NodeCapabilities
from control_plane.node_store import NodeStateStore
from tests.windows_permissions import assert_private_path
from control_plane.pki import (
    NodeCertificateAuthority,
    NodeEnrollmentService,
    generate_identity_csr,
)


class NodeCertificateRenewalAgentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.passphrase = b"renewal-agent-passphrase"
        self.authority = NodeCertificateAuthority(
            str(self.root / "ca"), passphrase=b"renewal-ca-passphrase-long"
        )
        self.fleet = NodeFleet(NodeStateStore(self.root / "fleet.json"))
        self.fleet.register(
            node_id="worker-a",
            credential_secret=b"worker-a-renewal-secret",
            capabilities=NodeCapabilities(
                operating_system="linux", architecture="x86_64",
                cpu_cores=4, memory_mb=4096, disk_gb=100, runtimes=("oci",),
            ),
        )
        self.enrollment = NodeEnrollmentService(
            fleet=self.fleet, authority=self.authority,
            database_path=str(self.root / "enrollment.sqlite"),
        )
        key, csr = generate_identity_csr(
            "node",
            "worker-a",
            passphrase=self.passphrase,
            dns_names=("worker-a.internal",),
            ip_addresses=("127.0.0.1",),
        )
        token = self.enrollment.issue_bootstrap_token("worker-a")
        cert = self.enrollment.enroll("worker-a", token, csr)
        self.identity_dir = self.root / "identity"
        NodeCertificateRenewalAgent.install_initial_identity(
            str(self.identity_dir), cert, key
        )

    def _current_generation(self):
        current = self.identity_dir / "current"
        if current.is_symlink():
            return current.resolve()
        generation_name = current.read_text(encoding="ascii").strip()
        return self.identity_dir / "generations" / generation_name

    def _current_generation_name(self):
        return self._current_generation().name

    def _assert_private_file_permissions(self, path):
        from tests.private_path_assertions import assert_private_path
        assert_private_path(self, path)

    def tearDown(self):
        self.enrollment.close()
        self.authority.close()
        self.temp.cleanup()

    def _current_generation(self):
        current = self.identity_dir / "current"
        if current.is_symlink():
            return current.resolve()
        return self.identity_dir / "generations" / current.read_text(encoding="ascii").strip()

    def _current_marker(self):
        current = self.identity_dir / "current"
        return current.readlink() if current.is_symlink() else current.read_text(encoding="ascii")

    def _agent(self, *, clock, client_factory, callback=None, valid_days=30):
        return NodeCertificateRenewalAgent(
            node_id="worker-a",
            identity_dir=str(self.identity_dir),
            renewal_url="https://controller.internal",
            server_ca=str(self.authority.cert_path),
            key_passphrase=self.passphrase,
            renew_before_days=10,
            valid_days=valid_days,
            client_factory=client_factory,
            on_identity_rotated=callback,
            clock=clock,
            jitter=lambda delay: delay,
        )

    def test_not_due_certificate_is_left_untouched(self):
        old_link = self._current_generation_name()
        calls = []
        def factory(*args, **kwargs):
            calls.append(True)
            raise AssertionError("renewal client must not be created before threshold")
        agent = self._agent(
            clock=lambda: datetime.now(timezone.utc),
            client_factory=factory,
        )
        self.assertEqual(agent.renew_if_due(), RenewalAgentStatus.NOT_DUE)
        self.assertEqual(calls, [])
        self.assertEqual(self._current_generation_name(), old_link)

    def test_due_certificate_renews_and_atomically_switches_matching_pair(self):
        old_cert = agent_cert = (self._current_generation() / "cert.pem").read_bytes()
        calls = []
        enrollment = self.enrollment
        class FakeClient:
            def __init__(self, **kwargs):
                self.old_certificate = Path(kwargs["client_cert"]).read_bytes()
            def renew(self, node_id, csr, *, valid_days=30):
                calls.append(node_id)
                replacement = enrollment.renew_authenticated_certificate(
                    node_id, csr, self.old_certificate, valid_days=valid_days
                )
                return SimpleNamespace(node_id=node_id, certificate_pem=replacement)
        agent = self._agent(
            clock=lambda: datetime.now(timezone.utc) + timedelta(days=25),
            client_factory=lambda *args, **kwargs: FakeClient(**kwargs),
        )
        old_link = self._current_generation_name()
        self.assertEqual(agent.renew_if_due(), RenewalAgentStatus.RENEWED)
        self.assertEqual(calls, ["worker-a"])
        self.assertNotEqual(self._current_generation_name(), old_link)
        new_cert = (self._current_generation() / "cert.pem").read_bytes()
        new_key = (self._current_generation() / "key.pem").read_bytes()
        self.assertNotEqual(new_cert, old_cert)
        self.assertIn(b"ENCRYPTED", new_key)
        self.assertTrue(self.authority.verify_identity(new_cert, "node", "worker-a"))
        new_san = x509.load_pem_x509_certificate(new_cert).extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        self.assertEqual(
            new_san.get_values_for_type(x509.DNSName), ["worker-a.internal"]
        )
        self.assertEqual(
            tuple(str(value) for value in new_san.get_values_for_type(x509.IPAddress)),
            ("127.0.0.1",),
        )
        self.assertFalse(self.authority.verify_identity(old_cert, "node", "worker-a"))
        self._assert_private_file_permissions(
            self._current_generation() / "cert.pem"
        )
        self._assert_private_file_permissions(
            self._current_generation() / "key.pem"
        )

    def test_invalid_replacement_leaves_current_generation_unchanged(self):
        old_link = self._current_generation_name()
        old_cert = (self._current_generation() / "cert.pem").read_bytes()
        class FakeClient:
            def __init__(self, **kwargs):
                pass
            def renew(self, node_id, csr, *, valid_days=30):
                return SimpleNamespace(node_id=node_id, certificate_pem=old_cert)
        agent = self._agent(
            clock=lambda: datetime.now(timezone.utc) + timedelta(days=25),
            client_factory=lambda *args, **kwargs: FakeClient(**kwargs),
        )
        with self.assertRaisesRegex(Exception, "CSR key|validity"):
            agent.renew_if_due()
        self.assertEqual(self._current_generation_name(), old_link)
        self.assertTrue(self.authority.verify_identity(old_cert, "node", "worker-a"))

    def test_failed_reload_callback_is_retried_without_reusing_revoked_certificate(self):
        attempts = []
        enrollment = self.enrollment
        class FakeClient:
            def __init__(self, **kwargs):
                self.old_certificate = Path(kwargs["client_cert"]).read_bytes()
            def renew(self, node_id, csr, *, valid_days=30):
                replacement = enrollment.renew_authenticated_certificate(
                    node_id, csr, self.old_certificate, valid_days=valid_days
                )
                return SimpleNamespace(node_id=node_id, certificate_pem=replacement)
        def callback(cert_path, key_path):
            attempts.append(Path(cert_path).read_bytes())
            if len(attempts) == 1:
                raise RuntimeError("simulated TLS reload failure")
        agent = self._agent(
            clock=lambda: datetime.now(timezone.utc) + timedelta(days=25),
            client_factory=lambda *args, **kwargs: FakeClient(**kwargs),
            callback=callback,
            valid_days=90,
        )
        old_cert = (self._current_generation() / "cert.pem").read_bytes()
        with self.assertRaisesRegex(RuntimeError, "reload failure"):
            agent.renew_if_due()
        new_cert = (self._current_generation() / "cert.pem").read_bytes()
        self.assertNotEqual(new_cert, old_cert)
        self.assertFalse(self.authority.verify_identity(old_cert, "node", "worker-a"))
        self.assertTrue((self.identity_dir / "reload-required").exists())
        # The retry must reload the already-installed identity, not attempt to
        # renew again using the now-revoked certificate.
        self.assertEqual(agent.renew_if_due(), RenewalAgentStatus.NOT_DUE)
        self.assertEqual(len(attempts), 2)
        self.assertEqual(attempts[0], new_cert)
        self.assertEqual(attempts[1], new_cert)
        self.assertFalse((self.identity_dir / "reload-required").exists())

    def test_reload_callback_runs_only_after_durable_generation_switch(self):
        observed = []
        enrollment = self.enrollment
        class FakeClient:
            def __init__(self, **kwargs):
                self.old_certificate = Path(kwargs["client_cert"]).read_bytes()
            def renew(self, node_id, csr, *, valid_days=30):
                replacement = enrollment.renew_authenticated_certificate(
                    node_id, csr, self.old_certificate, valid_days=valid_days
                )
                return SimpleNamespace(node_id=node_id, certificate_pem=replacement)
        def callback(cert_path, key_path):
            observed.append((Path(cert_path).read_bytes(), Path(key_path).read_bytes()))
        agent = self._agent(
            clock=lambda: datetime.now(timezone.utc) + timedelta(days=25),
            client_factory=lambda *args, **kwargs: FakeClient(**kwargs),
            callback=callback,
        )
        self.assertEqual(agent.renew_if_due(), RenewalAgentStatus.RENEWED)
        self.assertEqual(len(observed), 1)
        self.assertTrue(self.authority.verify_identity(observed[0][0], "node", "worker-a"))
        self.assertIn(b"ENCRYPTED", observed[0][1])


if __name__ == "__main__":
    unittest.main()
