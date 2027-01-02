"""Browser-level test for the dashboard Rollbacks view and action flow."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from control_plane.authorization import AuthorizationStore
from control_plane.developer_platform import DeveloperPlatformStore
from control_plane.http_api import AegisHTTPAPI
from control_plane.rollback_plan import configure_rollback_store
from control_plane.state_store import SQLiteStateRepository

try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except Exception:
    PLAYWRIGHT_AVAILABLE = False

from tests.test_rollback_api import FakeDeploymentService, FakeExecutor, FakeRegistry, ARTIFACT


def api_request(base, token, method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Authorization": "Bearer " + token}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = Request(base + path, data=data, headers=headers, method=method)
    try:
        with urlopen(req, timeout=5) as response:
            return response.status, json.loads(response.read())
    except HTTPError as exc:
        return exc.code, json.loads(exc.read())


@unittest.skipUnless(PLAYWRIGHT_AVAILABLE, "Playwright is not installed")
class RollbackDashboardTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        configure_rollback_store(os.path.join(self.tempdir.name, "rollback.sqlite"))
        self.authz = AuthorizationStore(os.path.join(self.tempdir.name, "authz.sqlite"))
        self.authz.bind_role("api", "op-1", "operator", "project/p1/*")
        self.authz.bind_role("api", "op-1", "viewer", "org/default/*")
        self.authz.bind_role("api", "op-2", "operator", "project/p1/*")
        self.authz.bind_role("api", "op-2", "viewer", "org/default/*")
        self.token1 = self.authz.issue_token("api", "op-1", "dashboard")["token"]
        self.token2 = self.authz.issue_token("api", "op-2", "approver")["token"]
        self.platform = DeveloperPlatformStore(os.path.join(self.tempdir.name, "platform.sqlite"))
        self.platform.create_project("p1", "Project One")
        self.repository = SQLiteStateRepository(os.path.join(self.tempdir.name, "state.sqlite"))
        self.api = AegisHTTPAPI(
            repository=self.repository,
            deployment_service=FakeDeploymentService(),
            authorization_store=self.authz,
            artifact_registry=FakeRegistry(),
            developer_platform_store=self.platform,
            rollback_executor=FakeExecutor({
                "status": "SUCCESS",
                "error": None,
                "detail": "browser test rollback",
            }),
            bearer_token="dashboard-test-token-" + ("d" * 40),
            api_principal_id="op-1",
            port=0,
        )
        self.thread = threading.Thread(target=self.api.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://%s:%s" % self.api.address

    def tearDown(self):
        self.api.shutdown()
        self.api.server_close()
        self.thread.join(timeout=2)
        self.repository.close()
        try:
            self.platform.close()
        except Exception:
            pass
        self.tempdir.cleanup()

    def test_dashboard_creates_approves_and_executes_rollback(self):
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                page.on("dialog", lambda dialog: dialog.accept())
                page.goto(self.base + "/dashboard")
                page.click("#local-token")
                page.fill("#api", self.base)
                page.fill("#token", self.token1)
                page.click("#connect")
                page.wait_for_selector("#app:not([hidden])", timeout=10000)
                page.wait_for_selector('#project-select option[value="p1"]', state="attached", timeout=10000)
                page.wait_for_selector("#project-select", state="visible")
                page.select_option("#project-select", "p1")
                page.click('button[data-view="rollbacks"]')
                page.wait_for_selector("#view-rollbacks.active", timeout=10000)
                page.wait_for_function(
                    "() => document.getElementById('rb-count').textContent.includes('0 plan')",
                    timeout=10000,
                )

                page.fill("#rb-workload", "web")
                page.fill("#rb-generation", "3")
                page.fill("#rb-node", "node-c")
                page.fill("#rb-artifact", ARTIFACT)
                page.fill("#rb-config", '{"replicas": 3}')
                page.fill("#rb-reason", "browser rollback test")
                page.click("#rb-create")
                page.wait_for_function(
                    "() => document.querySelectorAll('#rb-plans .rollback-row').length >= 1",
                    timeout=10000,
                )
                self.assertIn("awaiting approval", page.inner_text("#rb-plans"))

                plan_id = page.eval_on_selector(
                    "#rb-plans button[data-action=approve]",
                    "el => el.dataset.planId",
                )
                status, payload = api_request(
                    self.base,
                    self.token2,
                    "POST",
                    f"/v1/rollback/projects/p1/plans/{plan_id}/approval",
                    {"decision": "approve"},
                )
                self.assertEqual(status, 200)
                self.assertTrue(payload["approval"]["approved"])

                page.click('button[data-view="rollbacks"]')
                page.wait_for_function(
                    "() => document.querySelectorAll('#rb-plans button[data-action=execute]').length >= 1",
                    timeout=10000,
                )
                page.click("#rb-plans button[data-action=execute]")
                page.wait_for_function(
                    "() => document.getElementById('rb-message').textContent.includes('Execution SUCCESS')",
                    timeout=10000,
                )
                page.wait_for_function(
                    "() => document.querySelector('#rb-plans .rollback-row')?.textContent.includes('SUCCESS')",
                    timeout=10000,
                )
                self.assertIn("SUCCESS", page.inner_text("#rb-plans"))
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()