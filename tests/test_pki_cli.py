import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from control_plane.fleet import NodeFleet
from control_plane.node_store import NodeStateStore
from control_plane.nodes import NodeCapabilities, NodeTrustState
from control_plane.pki import NodeCertificateAuthority, NodeEnrollmentService, generate_identity_csr
from control_plane.pki_cli import main


class PKIOperatorCLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.pki_dir = self.root / "pki"
        self.fleet_path = self.root / "fleet.json"
        self.enrollment_db = self.root / "enrollment.sqlite"
        self.ca_passphrase = b"operator-cli-ca-passphrase"
        authority = NodeCertificateAuthority(
            str(self.pki_dir), passphrase=self.ca_passphrase
        )
        authority.close()
        fleet = NodeFleet(NodeStateStore(self.fleet_path))
        fleet.register(
            node_id="worker-a",
            credential_secret=b"worker-a-independent-secret",
            capabilities=NodeCapabilities(
                operating_system="linux",
                architecture="x86_64",
                cpu_cores=4,
                memory_mb=4096,
                disk_gb=100,
                runtimes=("oci",),
            ),
        )

    def tearDown(self):
        self.temp.cleanup()

    def _args(self, *extra):
        return [
            "issue-token",
            "--node-id", "worker-a",
            "--fleet-state", str(self.fleet_path),
            "--pki-dir", str(self.pki_dir),
            "--enrollment-db", str(self.enrollment_db),
            *extra,
        ]

    def test_issues_one_time_token_without_exposing_ca_passphrase_in_arguments(self):
        output = io.StringIO()
        errors = io.StringIO()
        with patch("control_plane.pki_cli.getpass.getpass", return_value=self.ca_passphrase.decode()) as prompt:
            with redirect_stdout(output), redirect_stderr(errors):
                status = main(self._args("--ttl-seconds", "600"))
        self.assertEqual(status, 0, errors.getvalue())
        prompt.assert_called_once_with("AEGIS CA passphrase: ")
        result = json.loads(output.getvalue())
        self.assertEqual(result["node_id"], "worker-a")
        self.assertEqual(result["ttl_seconds"], 600)
        self.assertEqual(result["delivery"], "out-of-band only")
        self.assertTrue(result["token"])
        self.assertNotIn(self.ca_passphrase.decode(), output.getvalue())

        authority = NodeCertificateAuthority(
            str(self.pki_dir), passphrase=self.ca_passphrase
        )
        enrollment = NodeEnrollmentService(
            fleet=NodeFleet(NodeStateStore(self.fleet_path)),
            authority=authority,
            database_path=str(self.enrollment_db),
        )
        try:
            _, csr = generate_identity_csr(
                "node", "worker-a", passphrase=b"worker-private-key-passphrase"
            )
            certificate = enrollment.enroll("worker-a", result["token"], csr)
            self.assertTrue(authority.verify_identity(certificate, "node", "worker-a"))
            self.assertEqual(
                enrollment.fleet.get("worker-a").trust_state, NodeTrustState.PENDING
            )
            with self.assertRaisesRegex(PermissionError, "already consumed"):
                enrollment.enroll("worker-a", result["token"], csr)
        finally:
            enrollment.close()
            authority.close()

    def test_refuses_to_create_a_new_ca_for_a_mistyped_path(self):
        missing = self.root / "missing-pki"
        output = io.StringIO()
        errors = io.StringIO()
        with patch("control_plane.pki_cli.getpass.getpass") as prompt:
            with redirect_stdout(output), redirect_stderr(errors):
                status = main([
                    "issue-token",
                    "--node-id", "worker-a",
                    "--fleet-state", str(self.fleet_path),
                    "--pki-dir", str(missing),
                    "--enrollment-db", str(self.enrollment_db),
                ])
        self.assertEqual(status, 2)
        prompt.assert_not_called()
        self.assertEqual(output.getvalue(), "")
        self.assertIn("refusing to create a new CA", errors.getvalue())
        self.assertFalse(missing.exists())

    def test_revoked_node_cannot_receive_bootstrap_token(self):
        fleet = NodeFleet(NodeStateStore(self.fleet_path))
        fleet.revoke("worker-a")
        output = io.StringIO()
        errors = io.StringIO()
        with patch("control_plane.pki_cli.getpass.getpass", return_value=self.ca_passphrase.decode()):
            with redirect_stdout(output), redirect_stderr(errors):
                status = main(self._args())
        self.assertEqual(status, 2)
        self.assertEqual(output.getvalue(), "")
        self.assertIn("revoked nodes", errors.getvalue())

    def test_invalid_ttl_is_rejected(self):
        output = io.StringIO()
        errors = io.StringIO()
        with patch("control_plane.pki_cli.getpass.getpass", return_value=self.ca_passphrase.decode()):
            with redirect_stdout(output), redirect_stderr(errors):
                status = main(self._args("--ttl-seconds", "30"))
        self.assertEqual(status, 2)
        self.assertEqual(output.getvalue(), "")
        self.assertIn("TTL", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
