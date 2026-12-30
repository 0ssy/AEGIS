import json
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from remediation import execution_engine as engine
from remediation import approval_controller
from control_plane.authorization import AuthorizationStore


class TestExecutionEngine(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.plan_file = Path(self.temp_dir.name) / "plans.jsonl"
        self.approval_file = Path(self.temp_dir.name) / "approvals.jsonl"
        self.execution_file = Path(self.temp_dir.name) / "executions.jsonl"
        self.auth_db = Path(self.temp_dir.name) / "iam.sqlite"

        self.original_paths = (
            engine.PLAN_FILE,
            engine.APPROVAL_FILE,
            engine.EXECUTION_FILE,
        )
        self.addCleanup(self.restore_engine_paths)

        # Save original approval_controller paths
        self._original_approval_plan_file = approval_controller.PLAN_FILE
        self._original_approval_approval_file = approval_controller.APPROVAL_FILE

        engine.PLAN_FILE = self.plan_file
        engine.APPROVAL_FILE = self.approval_file
        engine.EXECUTION_FILE = self.execution_file

        # Align approval_controller paths so record_approval writes to the
        # same files that execute_plan reads.
        approval_controller.PLAN_FILE = self.plan_file
        approval_controller.APPROVAL_FILE = self.approval_file

        # Set up authorization store with an operator who can approve and execute
        self.auth_store = AuthorizationStore(str(self.auth_db))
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
            ]
        }

        self.approval = {
            "approval_id": "approval-001",
            "plan_id": "plan-001",
            "incident_id": "incident-001",
            "approved": True,
            "approved_by": "operator-alice",
            "approved_at": "2026-11-14T18:00:00+00:00",
        }

        self.write_jsonl(self.plan_file, [self.plan])

        self.approval_record = approval_controller.record_approval(
            self.plan,
            approver_principal_id="operator-alice",
            authorization_store=self.auth_store,
            resource_scope="project/proj-a/*",
        )

    def restore_engine_paths(self):
        (
            engine.PLAN_FILE,
            engine.APPROVAL_FILE,
            engine.EXECUTION_FILE
        ) = self.original_paths
        approval_controller.PLAN_FILE = self._original_approval_plan_file
        approval_controller.APPROVAL_FILE = self._original_approval_approval_file

    @staticmethod
    def write_jsonl(path, records):
        with path.open("w", encoding="utf-8") as file:
            for record in records:
                file.write(json.dumps(record) + "\n")

    @patch.object(engine, "get_process_diagnostics", return_value=[])
    def test_approved_plan_executes(self, mock_diagnostics):
        result = engine.execute_plan(
            "plan-001",
            principal_id="operator-alice",
            authorization_store=self.auth_store,
            resource_scope="project/proj-a/*",
        )

        self.assertEqual(result["execution_status"], "SUCCESS")
        mock_diagnostics.assert_called_once()

        updated_plans = engine.read_jsonl(self.plan_file)
        self.assertEqual(updated_plans[0]["execution_status"], "EXECUTED")

    def test_unapproved_plan_is_rejected(self):
        # Clear the approvals file
        self.approval_file.write_text("")

        with self.assertRaises(PermissionError):
            engine.execute_plan(
                "plan-001",
                principal_id="operator-alice",
                authorization_store=self.auth_store,
                resource_scope="project/proj-a/*",
            )

    def test_unknown_plan_is_rejected(self):
        with self.assertRaises(ValueError):
            engine.execute_plan(
                "unknown-plan",
                principal_id="operator-alice",
                authorization_store=self.auth_store,
                resource_scope="project/proj-a/*",
            )

    def test_duplicate_execution_is_rejected(self):
        self.write_jsonl(
            self.execution_file,
            [{"plan_id": "plan-001"}]
        )

        with self.assertRaises(ValueError):
            engine.execute_plan(
                "plan-001",
                principal_id="operator-alice",
                authorization_store=self.auth_store,
                resource_scope="project/proj-a/*",
            )

    def test_unsupported_action_is_rejected(self):
        self.plan["recommendations"][0]["action"] = "DELETE_SYSTEM_FILES"
        self.write_jsonl(self.plan_file, [self.plan])

        with self.assertRaises(ValueError):
            engine.execute_plan(
                "plan-001",
                principal_id="operator-alice",
                authorization_store=self.auth_store,
                resource_scope="project/proj-a/*",
            )

    @patch.object(engine, "get_process_diagnostics", return_value=[])
    def test_execution_is_audited(self, mock_diagnostics):
        engine.execute_plan(
            "plan-001",
            principal_id="operator-alice",
            authorization_store=self.auth_store,
            resource_scope="project/proj-a/*",
        )

        records = engine.read_jsonl(self.execution_file)

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["plan_id"], "plan-001")
        self.assertEqual(records[0]["approval_id"], self.approval_record["approval_id"])

    def test_successful_audit_reconciles_plan_status(self):
        execution = {
            "execution_id": "execution-001",
            "plan_id": "plan-001",
            "incident_id": "incident-001",
            "approval_id": "approval-001",
            "executed_at": "2026-11-14T18:00:00+00:00",
            "execution_status": "SUCCESS",
            "results": []
        }

        self.write_jsonl(self.execution_file, [execution])

        plans = engine.read_jsonl(self.plan_file)

        changed = engine.reconcile_execution_state(
            plans,
            [execution]
        )

        updated_plans = engine.read_jsonl(self.plan_file)

        self.assertTrue(changed)
        self.assertEqual(updated_plans[0]["execution_status"], "EXECUTED")
        self.assertEqual(
            updated_plans[0]["execution_id"],
            "execution-001"
        )
        self.assertEqual(
            updated_plans[0]["executed_at"],
            execution["executed_at"]
        )

    def test_mismatched_execution_id_is_rejected(self):
        execution = {
            "execution_id": "execution-001",
            "plan_id": "plan-001",
            "incident_id": "incident-001",
            "approval_id": "approval-001",
            "executed_at": "2026-11-14T18:00:00+00:00",
            "execution_status": "SUCCESS",
            "results": []
        }

        self.plan["execution_status"] = "EXECUTED"
        self.plan["execution_id"] = "different-execution"
        self.write_jsonl(self.plan_file, [self.plan])
        self.write_jsonl(self.execution_file, [execution])

        plans = engine.read_jsonl(self.plan_file)

        with self.assertRaises(ValueError):
            engine.reconcile_execution_state(plans, [execution])

    def test_duplicate_successful_audit_records_are_rejected(self):
        execution_one = {
            "execution_id": "execution-001",
            "plan_id": "plan-001",
            "incident_id": "incident-001",
            "approval_id": "approval-001",
            "executed_at": "2026-11-14T18:00:00+00:00",
            "execution_status": "SUCCESS",
            "results": []
        }
        execution_two = {
            "execution_id": "execution-002",
            "plan_id": "plan-001",
            "incident_id": "incident-001",
            "approval_id": "approval-001",
            "executed_at": "2026-11-14T18:00:00+00:00",
            "execution_status": "SUCCESS",
            "results": []
        }

        self.write_jsonl(
            self.execution_file,
            [execution_one, execution_two]
        )

        plans = engine.read_jsonl(self.plan_file)

        with self.assertRaises(ValueError):
            engine.reconcile_execution_state(
                plans,
                [execution_one, execution_two]
            )


if __name__ == "__main__":
    unittest.main()
