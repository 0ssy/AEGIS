"""Startup persistence, fail-closed initialization, and restart tests."""
from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace

from control_plane.local_runtime import LocalControlPlaneRuntime as LocalRuntime, LocalRuntimeError
from control_plane.rollback_executor import RolloutRollbackExecutor
from control_plane.rollback_plan import (
    configure_rollback_store,
    create_rollback_plan,
    decide_rollback_plan,
    execute_rollback_plan,
    get_plan_details,
)
from control_plane.release_snapshot import create_release_snapshot


ARTIFACT = "sha256:" + ("b" * 64)


class RecordingExecutor:
    def __init__(self, result=None):
        self.result = result or {"status": "SUCCESS", "error": None, "detail": "ok"}
        self.calls = []

    def __call__(self, plan, approval, claim):
        self.calls.append(plan.plan_id)
        return dict(self.result)


class StartupPersistenceTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tempdir.cleanup)
        self.runtimes = []

    def _runtime(self, data_dir):
        runtime = LocalRuntime(
            data_dir=data_dir,
            node_id="node-1",
            build_roots=(self.tempdir.name,),
            api_token="test-api-token-" + ("t" * 40),
        )
        self.runtimes.append(runtime)
        return runtime

    def _stub_coordinator(self):
        return SimpleNamespace(
            rollback=lambda rollout_id: None,
            store=SimpleNamespace(list=lambda **kwargs: ()),
        )

    def tearDown(self):
        for runtime in self.runtimes:
            try:
                runtime.close()
            except Exception:
                pass

    def _runtime(self, data_dir):
        return LocalRuntime(
            data_dir=data_dir,
            node_id="node-1",
            build_roots=(self.tempdir.name,),
            api_token="test-api-token-" + ("t" * 40),
        )

    def _plan(self, runtime, scope="p1", workload="web"):
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        snapshot = create_release_snapshot(
            scope=scope,
            workload_id=workload,
            artifact_id=ARTIFACT,
            config={"replicas": 1},
            target_generation=2,
            created_at=now,
        )
        return create_rollback_plan(
            scope=scope,
            workload_id=workload,
            snapshot=snapshot,
            target_generation=2,
            target_node_id="node-b",
            reason="persistence test",
            generated_by_principal_id="local-api",
            generated_at=now,
        )

    def test_startup_uses_data_dir_and_builds_real_executor(self):
        data_dir = os.path.join(self.tempdir.name, "data")
        runtime = self._runtime(data_dir)
        runtime.rollout_coordinator = self._stub_coordinator()
        path = runtime.configure_rollback_persistence()
        self.assertEqual(path, os.path.join(data_dir, "rollback.sqlite"))
        self.assertTrue(os.path.isfile(path))
        self.assertIsInstance(runtime.rollback_executor, RolloutRollbackExecutor)
        self.assertIs(runtime.api.rollback_executor, runtime.rollback_executor)

    def test_startup_failure_does_not_fall_back_to_temp(self):
        data_dir = os.path.join(self.tempdir.name, "blocked")
        os.mkdir(data_dir)
        os.mkdir(os.path.join(data_dir, "rollback.sqlite"))
        runtime = self._runtime(data_dir)
        with self.assertRaises(LocalRuntimeError):
            runtime.configure_rollback_persistence()
        self.assertIsNone(runtime.rollback_store_path)
        self.assertIsNone(runtime.api.rollback_executor)

    def test_restart_preserves_plan_and_execution(self):
        data_dir = os.path.join(self.tempdir.name, "data")
        runtime1 = self._runtime(data_dir)
        runtime1.rollout_coordinator = self._stub_coordinator()
        runtime1.configure_rollback_persistence()
        configure_rollback_store(runtime1.rollback_store_path)
        runtime1.authorization_store.bind_role(
            "bootstrap", "approver-1", "operator", "*"
        )
        plan = self._plan(runtime1)
        approval = decide_rollback_plan(
            plan,
            "approver-1",
            runtime1.authorization_store,
            "*",
            "approve",
        )
        executor = RecordingExecutor()
        execution = execute_rollback_plan(
            plan.plan_id,
            principal_id="local-api",
            authorization_store=runtime1.authorization_store,
            resource_scope="*",
            executor=executor,
        )
        self.assertEqual(execution["execution_status"], "SUCCESS")
        self.assertEqual(len(executor.calls), 1)

        runtime2 = self._runtime(data_dir)
        runtime2.rollout_coordinator = self._stub_coordinator()
        runtime2.configure_rollback_persistence()
        details = get_plan_details(plan.plan_id)
        self.assertIsNotNone(details)
        self.assertEqual(details["execution_status"], "EXECUTED")
        self.assertEqual(len(details["executions"]), 1)
        self.assertEqual(details["executions"][0]["status"], "SUCCESS")
        self.assertIsInstance(runtime2.rollback_executor, RolloutRollbackExecutor)

    def test_schema_migration_preserves_rows_on_startup(self):
        data_dir = os.path.join(self.tempdir.name, "data")
        runtime1 = self._runtime(data_dir)
        runtime1.configure_rollback_persistence()
        configure_rollback_store(runtime1.rollback_store_path)
        plan = self._plan(runtime1)

        connection = sqlite3.connect(runtime1.rollback_store_path)
        try:
            connection.execute("PRAGMA user_version=0")
            connection.commit()
        finally:
            connection.close()

        runtime2 = self._runtime(data_dir)
        runtime2.configure_rollback_persistence()
        self.assertIsNotNone(get_plan_details(plan.plan_id))
        connection = sqlite3.connect(runtime2.rollback_store_path)
        try:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            marker = connection.execute(
                "SELECT version FROM rollback_schema_migrations WHERE version=1"
            ).fetchone()
        finally:
            connection.close()
        self.assertEqual(version, 1)
        self.assertIsNotNone(marker)


if __name__ == "__main__":
    unittest.main()