"""HTTP API tests for durable rollback plans, approvals, executions, and reconciliation."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from control_plane.authorization import AuthorizationStore
from control_plane.http_api import AegisHTTPAPI
from control_plane.rollback_plan import configure_rollback_store


TOKEN = "rollback-api-token-" + ("r" * 48)
ARTIFACT = "sha256:" + ("a" * 64)
_UNSET = object()


class FakeDeploymentService:
    def deploy(self, request):
        raise NotImplementedError


class FakeRegistry:
    def __init__(self, artifacts=None):
        self.artifacts = artifacts or {ARTIFACT: {"artifact_id": ARTIFACT}}

    def get(self, artifact_id, verify=True, missing_ok=False):
        if artifact_id not in self.artifacts:
            if missing_ok:
                return None
            raise KeyError(artifact_id)
        return self.artifacts[artifact_id]


class FakeExecutor:
    def __init__(self, result=None):
        self.result = result or {"status": "SUCCESS", "error": None, "detail": "ok"}
        self.calls = []

    def __call__(self, plan, approval, claim):
        self.calls.append(
            {
                "plan_id": plan.plan_id,
                "approval_id": approval["approval_id"],
                "execution_id": claim["execution_id"],
            }
        )
        return dict(self.result)


class RollbackAPITests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.rollback_db = os.path.join(self.tempdir.name, "rollback.sqlite")
        configure_rollback_store(self.rollback_db)
        self.authz = AuthorizationStore(os.path.join(self.tempdir.name, "authz.sqlite"))
        self.authz.bind_role("api", "dev-1", "developer", "project/p1/*")
        self.authz.bind_role("api", "op-1", "operator", "project/p1/*")
        self.authz.bind_role("api", "op-1", "viewer", "org/default/*")
        self.authz.bind_role("api", "op-2", "operator", "project/p2/*")
        self.authz.bind_role("api", "op-3", "operator", "project/p1/*")
        self.authz.bind_role("api", "viewer-1", "viewer", "project/p1/*")
        self.registry = FakeRegistry()
        self.executor = FakeExecutor()
        self.apis = []
        self.tokens = {}

    def _token(self, principal):
        if principal not in self.tokens:
            self.tokens[principal] = self.authz.issue_token(
                "api", principal, "rollback test"
            )["token"]
        return self.tokens[principal]

    def tearDown(self):
        for api in self.apis:
            api.shutdown()
            api.server_close()
        self.authz = None

    def _api(self, principal, executor=_UNSET):
        if executor is _UNSET:
            executor = self.executor
        api = AegisHTTPAPI(
            repository=object(),
            deployment_service=FakeDeploymentService(),
            bearer_token=TOKEN,
            authorization_store=self.authz,
            artifact_registry=self.registry,
            rollback_executor=executor,
            api_principal_id=principal,
            port=0,
        )
        api._test_token = self._token(principal)
        thread = threading.Thread(target=api.serve_forever, daemon=True)
        thread.start()
        self.apis.append(api)
        return api

    def request(self, api, path, *, method="GET", body=None):
        headers = {"Authorization": "Bearer " + api._test_token}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = Request("http://%s:%s%s" % (api.address[0], api.address[1], path),
                     data=data, headers=headers, method=method)
        try:
            with urlopen(req, timeout=3) as response:
                return response.status, json.loads(response.read())
        except HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def _plan_body(self, **overrides):
        body = {
            "workload_id": "web",
            "target_generation": 2,
            "target_node_id": "node-b",
            "artifact_id": ARTIFACT,
            "config": {"replicas": 2},
            "reason": "test rollback",
        }
        body.update(overrides)
        return body

    def _create(self, api, **overrides):
        return self.request(api, "/v1/rollback/projects/p1/plans", method="POST",
                            body=self._plan_body(**overrides))

    def _approve(self, api, plan_id, decision="approve"):
        return self.request(
            api,
            f"/v1/rollback/projects/p1/plans/{plan_id}/approval",
            method="POST",
            body={"decision": decision},
        )

    def _execute(self, api, plan_id, confirm=True):
        body = {"confirm": confirm} if confirm is not None else {}
        return self.request(
            api,
            f"/v1/rollback/projects/p1/plans/{plan_id}/execution",
            method="POST",
            body=body,
        )

    def test_openapi_documents_routes(self):
        api = self._api("op-1")
        status, payload = self.request(api, "/openapi.json")
        self.assertEqual(status, 200)
        paths = payload["paths"]
        for route in (
            "/v1/rollback/projects/{scope}/plans",
            "/v1/rollback/projects/{scope}/plans/{plan_id}",
            "/v1/rollback/projects/{scope}/plans/{plan_id}/approval",
            "/v1/rollback/projects/{scope}/plans/{plan_id}/execution",
            "/v1/rollback/projects/{scope}/executions/{execution_id}/reconcile",
        ):
            self.assertIn(route, paths)
        self.assertIn("BearerAuth", payload["components"]["securitySchemes"])

    def test_create_list_and_get_are_audited(self):
        api = self._api("op-1")
        status, payload = self._create(api)
        self.assertEqual(status, 201)
        plan = payload["plan"]
        self.assertEqual(plan["scope"], "p1")
        self.assertEqual(plan["execution_status"], "NOT_EXECUTED")
        self.assertIsNone(plan["approval"])
        self.assertEqual(plan["executions"], [])
        self.assertTrue(plan["plan_hash"])

        status, listed = self.request(api, "/v1/rollback/projects/p1/plans")
        self.assertEqual(status, 200)
        self.assertEqual([item["plan_id"] for item in listed["plans"]], [plan["plan_id"]])

        status, details = self.request(
            api, f"/v1/rollback/projects/p1/plans/{plan['plan_id']}"
        )
        self.assertEqual(status, 200)
        self.assertEqual(details["plan_id"], plan["plan_id"])

        actions = [event["action"] for event in self.authz.audit_events(limit=100)]
        self.assertIn("rollback.plan", actions)

    def test_developer_can_create_but_not_approve_or_execute(self):
        api = self._api("dev-1")
        status, payload = self._create(api)
        self.assertEqual(status, 201)
        plan_id = payload["plan"]["plan_id"]
        self.assertEqual(self._approve(api, plan_id)[0], 403)
        self.assertEqual(self._execute(api, plan_id)[0], 403)

    def test_viewer_cannot_create(self):
        api = self._api("viewer-1")
        status, _ = self._create(api)
        self.assertEqual(status, 403)

    def test_self_approval_is_prohibited_and_single_decision_enforced(self):
        creator = self._api("op-1")
        status, payload = self._create(creator)
        plan_id = payload["plan"]["plan_id"]
        status, payload = self._approve(creator, plan_id)
        self.assertEqual(status, 409)
        self.assertIn("Self-approval", payload["error"])

        approver = self._api("op-3")
        status, payload = self._approve(approver, plan_id)
        self.assertEqual(status, 200)
        self.assertTrue(payload["approval"]["approved"])
        status, _ = self._approve(approver, plan_id)
        self.assertEqual(status, 409)

    def test_rejected_plan_cannot_execute(self):
        api = self._api("dev-1")
        status, payload = self._create(api)
        plan_id = payload["plan"]["plan_id"]
        operator = self._api("op-1")
        status, payload = self._approve(operator, plan_id, decision="reject")
        self.assertEqual(status, 200)
        self.assertFalse(payload["approval"]["approved"])
        status, payload = self._execute(operator, plan_id)
        self.assertEqual(status, 409)
        self.assertIn("not approved", payload["error"])

    def test_execution_requires_confirmation_and_approval(self):
        api = self._api("dev-1")
        status, payload = self._create(api)
        plan_id = payload["plan"]["plan_id"]
        operator = self._api("op-1")
        self.assertEqual(self._execute(operator, plan_id, confirm=False)[0], 422)
        self.assertEqual(self._execute(operator, plan_id, confirm=None)[0], 422)
        self.assertEqual(self._execute(operator, plan_id)[0], 409)

        status, payload = self._approve(operator, plan_id)
        self.assertEqual(status, 200)
        status, payload = self._execute(operator, plan_id)
        self.assertEqual(status, 200)
        self.assertEqual(payload["execution"]["execution_status"], "SUCCESS")
        self.assertEqual(payload["plan"]["execution_status"], "EXECUTED")
        self.assertEqual(len(self.executor.calls), 1)

        status, payload = self._execute(operator, plan_id)
        self.assertEqual(status, 409)
        self.assertIn("not eligible", payload["error"])

    def test_indeterminate_execution_and_reconciliation(self):
        creator = self._api("dev-1")
        status, payload = self._create(creator)
        plan_id = payload["plan"]["plan_id"]
        api = self._api("op-1", executor=FakeExecutor({
            "status": "INDETERMINATE",
            "error": "coordinator timeout",
            "detail": "traffic may have switched",
        }))
        status, payload = self._approve(api, plan_id)
        self.assertEqual(status, 200)
        status, payload = self._execute(api, plan_id)
        self.assertEqual(status, 200)
        self.assertEqual(payload["execution"]["execution_status"], "INDETERMINATE")
        self.assertTrue(payload["execution"]["reconcile_required"])

        status, payload = self.request(
            api,
            f"/v1/rollback/projects/p1/executions/{payload['execution']['execution_id']}/reconcile",
            method="POST",
            body={"outcome": "SUCCESS", "detail": "verified"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["execution"]["status"], "SUCCESS")
        self.assertFalse(payload["execution"]["reconcile_required"])

    def test_executor_not_configured_fails_closed(self):
        creator = self._api("dev-1")
        status, payload = self._create(creator)
        plan_id = payload["plan"]["plan_id"]
        api = self._api("op-1", executor=None)
        status, _ = self._approve(api, plan_id)
        self.assertEqual(status, 200)
        status, payload = self._execute(api, plan_id)
        self.assertEqual(status, 503)

    def test_cross_scope_access_is_not_found(self):
        p1_api = self._api("op-1")
        status, payload = self._create(p1_api)
        plan_id = payload["plan"]["plan_id"]
        p2_api = self._api("op-2")
        status, payload = self.request(
            p2_api, f"/v1/rollback/projects/p2/plans/{plan_id}"
        )
        self.assertEqual(status, 404)
        status, payload = self.request(
            p2_api,
            f"/v1/rollback/projects/p2/plans/{plan_id}/execution",
            method="POST",
            body={"confirm": True},
        )
        self.assertEqual(status, 404)

    def test_tampered_plan_hash_fails_closed(self):
        creator = self._api("dev-1")
        status, payload = self._create(creator)
        plan_id = payload["plan"]["plan_id"]
        api = self._api("op-1")
        status, _ = self._approve(api, plan_id)
        self.assertEqual(status, 200)
        import sqlite3
        connection = sqlite3.connect(self.rollback_db)
        try:
            connection.execute(
                "UPDATE rollback_plans SET plan_hash=? WHERE plan_id=?",
                ("0" * 64, plan_id),
            )
            connection.commit()
        finally:
            connection.close()
        status, payload = self._execute(api, plan_id)
        self.assertEqual(status, 409)
        self.assertIn("hash", payload["error"].lower())


if __name__ == "__main__":
    unittest.main()