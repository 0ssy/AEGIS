import unittest
import tempfile
import json
from pathlib import Path
from unittest.mock import patch

from remediation import approval_controller
from remediation import execution_engine
from control_plane.authorization import AuthorizationStore, AuthorizationError


class TestRemediationAuditChain(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        self.db_path = str(Path(self.tmp.name) / "iam.sqlite")
        self.auth_store = AuthorizationStore(self.db_path)

        # Create an operator
        self.auth_store.bind_role("root", "operator-alice", "operator", "project/proj-a/*")

        self.plan = {
            "plan_id": "plan-001",
            "incident_id": "incident-001",
            "machine": "IGGY",
            "execution_status": "NOT_EXECUTED",
            "approval_required": True,
            "generated_by_principal_id": "system",
            "recommendations": [
                {"action": "INSPECT_MEMORY_CONSUMING_PROCESSES"}
            ],
        }

        # Patch module-level file paths
        self._original_approval_file = approval_controller.APPROVAL_FILE
        self._original_plan_file = approval_controller.PLAN_FILE
        self._original_exec_plan_file = execution_engine.PLAN_FILE
        self._original_exec_approval_file = execution_engine.APPROVAL_FILE
        self._original_exec_exec_file = execution_engine.EXECUTION_FILE

        approval_controller.PLAN_FILE = Path(self.tmp.name) / "plans.jsonl"
        approval_controller.APPROVAL_FILE = Path(self.tmp.name) / "approvals.jsonl"
        execution_engine.PLAN_FILE = Path(self.tmp.name) / "plans.jsonl"
        execution_engine.APPROVAL_FILE = Path(self.tmp.name) / "approvals.jsonl"
        execution_engine.EXECUTION_FILE = Path(self.tmp.name) / "executions.jsonl"

        # Write the plan to the plan file
        with approval_controller.PLAN_FILE.open("w", encoding="utf-8") as f:
            f.write(json.dumps(self.plan) + "\n")

    def tearDown(self):
        approval_controller.PLAN_FILE = self._original_approval_file
        approval_controller.APPROVAL_FILE = self._original_plan_file
        execution_engine.PLAN_FILE = self._original_exec_plan_file
        execution_engine.APPROVAL_FILE = self._original_exec_approval_file
        execution_engine.EXECUTION_FILE = self._original_exec_exec_file
        self.tmp.cleanup()

    def test_approval_is_recorded_in_audit_chain(self):
        approval_controller.record_approval(
            self.plan,
            approver_principal_id="operator-alice",
            authorization_store=self.auth_store,
            resource_scope="project/proj-a/*",
        )

        # Verify the audit chain is still valid
        self.assertTrue(self.auth_store.verify_audit_chain())

        # Find the approval audit event
        events = self.auth_store.audit_events(limit=100)
        approval_events = [
            e for e in events
            if e["action"] == "remediation.approve"
            and e["details"].get("plan_id") == "plan-001"
        ]
        self.assertEqual(len(approval_events), 1)
        self.assertEqual(approval_events[0]["outcome"], "ALLOW")

    def test_execution_is_recorded_in_audit_chain(self):
        approval_controller.record_approval(
            self.plan,
            approver_principal_id="operator-alice",
            authorization_store=self.auth_store,
            resource_scope="project/proj-a/*",
        )

        with patch.object(execution_engine, "get_process_diagnostics", return_value=[]):
            execution_engine.execute_plan(
                "plan-001",
                principal_id="operator-alice",
                authorization_store=self.auth_store,
                resource_scope="project/proj-a/*",
            )

        # Verify the audit chain is still valid
        self.assertTrue(self.auth_store.verify_audit_chain())

        # Find the execution audit event
        events = self.auth_store.audit_events(limit=100)
        execution_events = [
            e for e in events
            if e["action"] == "remediation.execute"
            and e["details"].get("plan_id") == "plan-001"
        ]
        self.assertEqual(len(execution_events), 1)
        self.assertEqual(execution_events[0]["outcome"], "ALLOW")

    def test_audit_chain_remains_valid_after_approval_and_execution(self):
        approval_controller.record_approval(
            self.plan,
            approver_principal_id="operator-alice",
            authorization_store=self.auth_store,
            resource_scope="project/proj-a/*",
        )

        with patch.object(execution_engine, "get_process_diagnostics", return_value=[]):
            execution_engine.execute_plan(
                "plan-001",
                principal_id="operator-alice",
                authorization_store=self.auth_store,
                resource_scope="project/proj-a/*",
            )

        self.assertTrue(self.auth_store.verify_audit_chain())


class TestRemediationBypassPrevention(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        self.db_path = str(Path(self.tmp.name) / "iam.sqlite")
        self.auth_store = AuthorizationStore(self.db_path)

        self.auth_store.bind_role("root", "operator-alice", "operator", "project/proj-a/*")

        self.plan = {
            "plan_id": "plan-001",
            "incident_id": "incident-001",
            "machine": "IGGY",
            "execution_status": "NOT_EXECUTED",
            "approval_required": True,
            "generated_by_principal_id": "system",
            "recommendations": [
                {"action": "INSPECT_MEMORY_CONSUMING_PROCESSES"}
            ],
        }

        self._original_approval_file = approval_controller.APPROVAL_FILE
        self._original_plan_file = approval_controller.PLAN_FILE
        self._original_exec_plan_file = execution_engine.PLAN_FILE
        self._original_exec_approval_file = execution_engine.APPROVAL_FILE
        self._original_exec_exec_file = execution_engine.EXECUTION_FILE

        approval_controller.PLAN_FILE = Path(self.tmp.name) / "plans.jsonl"
        approval_controller.APPROVAL_FILE = Path(self.tmp.name) / "approvals.jsonl"
        execution_engine.PLAN_FILE = Path(self.tmp.name) / "plans.jsonl"
        execution_engine.APPROVAL_FILE = Path(self.tmp.name) / "approvals.jsonl"
        execution_engine.EXECUTION_FILE = Path(self.tmp.name) / "executions.jsonl"

        with approval_controller.PLAN_FILE.open("w", encoding="utf-8") as f:
            f.write(json.dumps(self.plan) + "\n")

    def tearDown(self):
        approval_controller.PLAN_FILE = self._original_approval_file
        approval_controller.APPROVAL_FILE = self._original_plan_file
        execution_engine.PLAN_FILE = self._original_exec_plan_file
        execution_engine.APPROVAL_FILE = self._original_exec_approval_file
        execution_engine.EXECUTION_FILE = self._original_exec_exec_file
        self.tmp.cleanup()

    def test_legacy_jsonl_approval_bypass_is_rejected(self):
        # Simulate a legacy JSONL approval written directly to the file
        # without going through control-plane authorization
        legacy_approval = {
            "approval_id": "legacy-approval-001",
            "plan_id": "plan-001",
            "incident_id": "incident-001",
            "approved": True,
            "approved_by": "unauthorized-actor",
            "approved_at": "2026-11-14T18:00:00+00:00",
        }
        with execution_engine.APPROVAL_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(legacy_approval) + "\n")

        # Executing the plan should fail because the legacy approval
        # bypasses control-plane authorization
        with patch.object(execution_engine, "get_process_diagnostics", return_value=[]):
            with self.assertRaises(AuthorizationError):
                execution_engine.execute_plan(
                    "plan-001",
                    principal_id="operator-alice",
                    authorization_store=self.auth_store,
                    resource_scope="project/proj-a/*",
                )

    def test_execution_rejects_approval_without_authorization_record(self):
        # Write an approval directly to the JSONL file (bypassing
        # control-plane authorization)
        bypass_approval = {
            "approval_id": "bypass-approval-001",
            "plan_id": "plan-001",
            "incident_id": "incident-001",
            "approved": True,
            "approved_by": "bypass-actor",
            "approved_at": "2026-11-14T18:00:00+00:00",
        }
        with execution_engine.APPROVAL_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(bypass_approval) + "\n")

        # Execution should reject this bypass approval
        with patch.object(execution_engine, "get_process_diagnostics", return_value=[]):
            with self.assertRaises(AuthorizationError):
                execution_engine.execute_plan(
                    "plan-001",
                    principal_id="operator-alice",
                    authorization_store=self.auth_store,
                    resource_scope="project/proj-a/*",
                )


if __name__ == "__main__":
    unittest.main()
