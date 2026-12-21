import unittest
import tempfile
from pathlib import Path
from datetime import datetime, timedelta, timezone

from control_plane import DurableSchedulerStore, FencingError, LeaseBusyError


class TestDurableScheduler(unittest.TestCase):
    def setUp(self):
        self.store = DurableSchedulerStore()
        self.t0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.leader = self.store.acquire_controller("controller-a", now=self.t0, lease_seconds=10)

    def tearDown(self):
        self.store.close()

    def test_controller_epoch_fences_old_leader_after_expiry(self):
        successor = self.store.acquire_controller(
            "controller-b", now=self.t0 + timedelta(seconds=11), lease_seconds=10
        )
        self.assertEqual(successor.epoch, self.leader.epoch + 1)
        with self.assertRaises(FencingError):
            self.store.acquire_workload("job-1", "node-a", "controller-a", self.leader.epoch, now=self.t0 + timedelta(seconds=12))

    def test_live_controller_cannot_be_stolen(self):
        with self.assertRaises(LeaseBusyError):
            self.store.acquire_controller("controller-b", now=self.t0 + timedelta(seconds=1))

    def test_workload_lease_is_durable_and_attempts_increase(self):
        first = self.store.acquire_workload("job-1", "node-a", "controller-a", self.leader.epoch, now=self.t0)
        second = self.store.acquire_workload("job-1", "node-a", "controller-a", self.leader.epoch, now=self.t0 + timedelta(seconds=1))
        self.assertEqual(first.attempts, 1)
        self.assertEqual(second.attempts, 2)
        self.assertEqual(self.store.workload("job-1").attempts, 2)

    def test_live_workload_lease_cannot_move_to_another_node(self):
        self.store.acquire_workload(
            "job-1", "node-a", "controller-a", self.leader.epoch, now=self.t0
        )
        with self.assertRaises(LeaseBusyError):
            self.store.acquire_workload(
                "job-1", "node-b", "controller-a", self.leader.epoch,
                now=self.t0 + timedelta(seconds=1),
            )

    def test_live_workload_lease_blocks_other_controller(self):
        successor = self.store.acquire_controller("controller-b", now=self.t0 + timedelta(seconds=11))
        self.store.acquire_workload("job-1", "node-a", "controller-b", successor.epoch, now=self.t0 + timedelta(seconds=11))
        with self.assertRaises(FencingError):
            self.store.acquire_workload("job-1", "node-a", "controller-a", self.leader.epoch, now=self.t0 + timedelta(seconds=12))

    def test_dispatch_record_is_idempotent(self):
        self.store.acquire_workload("job-1", "node-a", "controller-a", self.leader.epoch, now=self.t0)
        first = self.store.record_dispatch("job-1", "node-a", "controller-a", self.leader.epoch, accepted=True, now=self.t0)
        second = self.store.record_dispatch("job-1", "node-a", "controller-a", self.leader.epoch, accepted=True, now=self.t0 + timedelta(seconds=1))
        self.assertFalse(first.duplicate)
        self.assertTrue(second.duplicate)
        self.assertEqual(second.node_id, "node-a")
        with self.assertRaises(FencingError):
            self.store.record_dispatch(
                "job-1", "node-b", "controller-a", self.leader.epoch,
                accepted=True, now=self.t0 + timedelta(seconds=2),
            )

    def test_dispatch_requires_the_active_lease_target(self):
        self.store.acquire_workload(
            "job-1", "node-a", "controller-a", self.leader.epoch, now=self.t0
        )
        with self.assertRaises(FencingError):
            self.store.record_dispatch(
                "job-1", "node-b", "controller-a", self.leader.epoch,
                accepted=True, now=self.t0,
            )

    def test_state_survives_store_reopen(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scheduler.sqlite3"
            first = DurableSchedulerStore(str(path))
            leader = first.acquire_controller("controller-a", now=self.t0)
            first.acquire_workload(
                "job-1", "node-a", "controller-a", leader.epoch, now=self.t0
            )
            first.close()

            reopened = DurableSchedulerStore(str(path))
            try:
                self.assertEqual(reopened.controller().controller_id, "controller-a")
                self.assertEqual(reopened.workload("job-1").node_id, "node-a")
            finally:
                reopened.close()

    def test_failure_injection_rolls_back_transaction(self):
        def fail(point):
            if point == "before_workload_commit":
                raise RuntimeError("injected crash")

        store = DurableSchedulerStore(failure_injector=fail)
        try:
            leader = store.acquire_controller("controller-a", now=self.t0)
            with self.assertRaisesRegex(RuntimeError, "injected crash"):
                store.acquire_workload("job-1", "node-a", "controller-a", leader.epoch, now=self.t0)
            self.assertIsNone(store.workload("job-1"))
        finally:
            store.close()

    def test_expired_workloads_are_recoverable_after_controller_crash(self):
        self.store.acquire_workload("job-1", "node-a", "controller-a", self.leader.epoch, lease_seconds=5, now=self.t0)
        self.assertEqual(self.store.recover_expired_workloads(now=self.t0 + timedelta(seconds=6)), ("job-1",))


if __name__ == "__main__":
    unittest.main()
