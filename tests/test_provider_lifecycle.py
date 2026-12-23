import tempfile
import unittest
from pathlib import Path

from control_plane.provider_lifecycle import ProviderLifecycleError, ProviderOperationStore


class FakeAdapter:
    def __init__(self):
        self.calls = []
        self.fail = False
    def provision_volume(self, scope, volume_id, capacity_bytes):
        self.calls.append(("provision", scope, volume_id, capacity_bytes))
        if self.fail:
            raise RuntimeError("secret provider detail")
        return {"volume_id": volume_id, "capacity_bytes": capacity_bytes}
    def delete_volume(self, scope, volume_id):
        self.calls.append(("delete", scope, volume_id))
        return True
    def verify_operation(self, operation):
        return {"state": "SUCCEEDED", "result": {"verified": True}}


class ProviderLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.adapter = FakeAdapter()
        self.store = ProviderOperationStore(
            str(Path(self.tmp.name) / "operations.sqlite"),
            {"local": self.adapter}, max_active_volumes=2,
            max_total_capacity_bytes=1000,
        )
    def tearDown(self):
        self.tmp.cleanup()

    def execute(self, key, op, volume, capacity=None):
        args = dict(provider_id="local", operation=op, idempotency_key=key,
                    scope="project-a", resource_id=volume)
        if capacity is not None:
            args["capacity_bytes"] = capacity
        return self.store.execute(**args)

    def test_provision_is_durable_and_idempotent(self):
        first = self.execute("key-1", "provision_volume", "vol-1", 400)
        second = self.execute("key-1", "provision_volume", "vol-1", 400)
        self.assertEqual(first, second)
        self.assertEqual(first["state"], "SUCCEEDED")
        self.assertEqual(len(self.adapter.calls), 1)
        self.assertEqual(self.store.get_by_idempotency_key("key-1")["state"], "SUCCEEDED")

    def test_idempotency_key_cannot_be_reused_for_different_request(self):
        self.execute("key-1", "provision_volume", "vol-1", 400)
        with self.assertRaisesRegex(ProviderLifecycleError, "different request"):
            self.execute("key-1", "provision_volume", "vol-2", 400)

    def test_volume_count_and_capacity_quotas_are_enforced(self):
        self.execute("key-1", "provision_volume", "vol-1", 600)
        with self.assertRaisesRegex(ProviderLifecycleError, "quota"):
            self.execute("key-2", "provision_volume", "vol-2", 500)

    def test_delete_releases_quota(self):
        self.execute("key-1", "provision_volume", "vol-1", 600)
        deleted = self.execute("key-2", "delete_volume", "vol-1")
        self.assertEqual(deleted["state"], "SUCCEEDED")
        created = self.execute("key-3", "provision_volume", "vol-2", 600)
        self.assertEqual(created["state"], "SUCCEEDED")

    def test_failed_operation_does_not_leak_provider_exception(self):
        self.adapter.fail = True
        with self.assertRaisesRegex(ProviderLifecycleError, "durable operation record"):
            self.execute("key-1", "provision_volume", "vol-1", 200)
        item = self.store.get_by_idempotency_key("key-1")
        self.assertEqual(item["state"], "FAILED")
        self.assertNotIn("secret", str(item))

    def test_running_operation_can_be_reconciled_from_provider_observation(self):
        import json, time
        request = {"provider_id":"local","operation":"provision_volume","scope":"project-a",
                   "resource_id":"vol-a","capacity_bytes":100,"snapshot_id":None,"backup_id":None}
        with self.store._connect() as db:
            db.execute("INSERT INTO provider_resources VALUES(?,?,?,?,?,?)",
                       ("local","project-a","vol-a",100,"PROVISIONING",time.time()))
            db.execute("INSERT INTO provider_operations VALUES(?,?,?,?,?,'RUNNING',NULL,NULL,?,?)",
                       ("op-crash","key-crash","local","provision_volume",
                        json.dumps(request,sort_keys=True,separators=(",",":")),time.time(),time.time()))
        result = self.store.reconcile(provider_id="local",operation_id="op-crash",scope="project-a")
        self.assertEqual(result["state"],"SUCCEEDED")
        self.assertEqual(result["result"],{"verified":True})
        with self.store._connect() as db:
            row = db.execute("SELECT state FROM provider_resources WHERE provider_id='local' AND scope='project-a' AND resource_id='vol-a'").fetchone()
        self.assertEqual(row["state"],"ACTIVE")

    def test_operation_history_is_filtered_by_scope(self):
        self.execute("key-1", "provision_volume", "vol-a", 100)
        other = dict(provider_id="local", operation="provision_volume", idempotency_key="key-2",
                     scope="project-b", resource_id="vol-b", capacity_bytes=100)
        self.store.execute(**other)
        self.assertEqual([item["idempotency_key"] for item in self.store.list_operations(scope="project-a")], ["key-1"])
        self.assertEqual([item["idempotency_key"] for item in self.store.list_operations(scope="project-b")], ["key-2"])

    def test_invalid_operation_rejected_before_side_effect(self):
        with self.assertRaisesRegex(ValueError, "unsupported"):
            self.execute("key-1", "launch_cloud", "vol-1")
        self.assertEqual(self.adapter.calls, [])


if __name__ == "__main__":
    unittest.main()
