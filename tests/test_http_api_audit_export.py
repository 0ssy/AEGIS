import json
import threading
import unittest
from pathlib import Path
import tempfile
from urllib.error import HTTPError
import urllib.request

from control_plane.authorization import AuthorizationStore
from control_plane.http_api import AegisHTTPAPI


class TestHttpApiAuditExport(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        self.db_path = str(Path(self.tmp.name) / "iam.sqlite")
        self.auth_store = AuthorizationStore(self.db_path)

        # Register the bearer token with the auth store
        self.auth_store.register_token("bootstrap", "admin", "test-token-" + "x" * 40)
        # Bind admin to operator role for audit.read permission
        self.auth_store.bind_role("bootstrap", "admin", "operator", "*")

        # Record some audit events
        self.auth_store.record_operation(
            "admin", "test.action", "project/test/resource", "ALLOW",
            {"detail": "test-event-1"}
        )
        self.auth_store.record_operation(
            "admin", "test.action", "project/test/resource", "DENY",
            {"detail": "test-event-2"}
        )

        self.api = AegisHTTPAPI(
            repository=None, deployment_service=None,
            secret_store=None, rollout_store=None,
            volume_replication_store=None,
            bearer_token="test-token-" + "x" * 40, port=0,
            authorization_store=self.auth_store,
        )
        self.thread = threading.Thread(target=self.api.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://%s:%s" % self.api.address

    def tearDown(self):
        self.api.shutdown()
        self.api.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def request(self, path, *, method="GET", token="test-token-" + "x" * 40):
        headers = {}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        req = urllib.request.Request(self.base + path, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=3) as response:
                return response.status, json.loads(response.read())
        except HTTPError as exc:
            body = exc.read()
            try:
                return exc.code, json.loads(body)
            except Exception:
                return exc.code, body.decode()

    def test_audit_export_returns_all_events(self):
        status, data = self.request("/v1/audit/export")
        self.assertEqual(status, 200)
        self.assertIn("events", data)
        self.assertIn("chain_hash", data)
        self.assertIn("event_count", data)
        self.assertGreaterEqual(data["event_count"], 2)
        self.assertGreaterEqual(len(data["events"]), 2)

    def test_audit_export_chain_hash_matches(self):
        status, data = self.request("/v1/audit/export")
        self.assertEqual(status, 200)
        # Verify chain hash is present and non-empty
        self.assertIsInstance(data["chain_hash"], str)
        self.assertEqual(len(data["chain_hash"]), 64)  # SHA-256 hex

    def test_audit_export_requires_authorization(self):
        status, data = self.request("/v1/audit/export", token=None)
        self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main()
