import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from control_plane.rollouts import (
    RolloutConflictError, RolloutCoordinator, RolloutError, RolloutPhase,
    RolloutStore,
)


class FakeClock:
    def __init__(self):
        self.value = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += timedelta(seconds=seconds)


class TestRolloutCoordinator(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store_path = str(Path(self.temp.name) / "rollouts.sqlite")
        self.store = RolloutStore(self.store_path)
        self.clock = FakeClock()
        self.ready = None
        self.switches = []
        self.restores = []
        self.stopped_candidates = []
        self.stopped_previous = []
        self.deploy_calls = []

        self.coordinator = RolloutCoordinator(
            self.store,
            readiness=lambda record: self.ready,
            switch_traffic=lambda record, node, generation: self.switches.append(
                (node, generation)
            ),
            restore_previous=lambda record: self.restores.append(record.rollout_id),
            stop_candidate=lambda record: self.stopped_candidates.append(record.rollout_id),
            stop_previous=lambda record: self.stopped_previous.append(record.rollout_id),
            stabilization_seconds=10,
            clock=self.clock,
        )

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def start(self, *, stateful=False):
        return self.coordinator.start(
            scope="project-a", workload_id="web",
            previous_generation=1, previous_node_id="node-a",
            target_generation=2, target_node_id="node-b",
            deploy=lambda: SimpleNamespace(status=SimpleNamespace(value="DISPATCHED")),
            stateful=stateful,
        )

    def test_waits_for_readiness_then_switches_and_delays_old_generation_cleanup(self):
        record = self.start()
        self.assertEqual(record.phase, RolloutPhase.WAITING_READINESS)
        self.assertEqual(self.coordinator.advance(record.rollout_id).phase, RolloutPhase.WAITING_READINESS)
        self.ready = True
        promoted = self.coordinator.advance(record.rollout_id)
        self.assertEqual(promoted.phase, RolloutPhase.STABILIZING)
        self.assertEqual(self.switches, [("node-b", 2)])
        self.assertEqual(self.stopped_previous, [])
        self.clock.advance(9)
        self.assertEqual(self.coordinator.advance(record.rollout_id).phase, RolloutPhase.STABILIZING)
        self.clock.advance(1)
        succeeded = self.coordinator.advance(record.rollout_id)
        self.assertEqual(succeeded.phase, RolloutPhase.SUCCEEDED)
        self.assertEqual(self.stopped_previous, [record.rollout_id])

    def test_failed_candidate_readiness_restores_previous_traffic_and_state(self):
        record = self.start()
        self.ready = False
        result = self.coordinator.advance(record.rollout_id)
        self.assertEqual(result.phase, RolloutPhase.ROLLED_BACK)
        self.assertEqual(self.switches, [("node-a", 1)])
        self.assertEqual(self.restores, [record.rollout_id])
        self.assertEqual(self.stopped_candidates, [record.rollout_id])
        self.assertEqual(self.stopped_previous, [])

    def test_post_promotion_health_failure_rolls_traffic_back_before_cleanup(self):
        record = self.start()
        self.ready = True
        self.coordinator.advance(record.rollout_id)
        self.ready = False
        result = self.coordinator.advance(record.rollout_id)
        self.assertEqual(result.phase, RolloutPhase.ROLLED_BACK)
        self.assertEqual(self.switches, [("node-b", 2), ("node-a", 1)])
        self.assertEqual(self.restores, [record.rollout_id])
        self.assertEqual(self.stopped_candidates, [record.rollout_id])
        self.assertEqual(self.stopped_previous, [])

    def test_traffic_switch_failure_restores_previous_target(self):
        record = self.start()
        self.ready = True
        calls = []
        def switch(_record, node, generation):
            calls.append((node, generation))
            if node == "node-b":
                raise RuntimeError("router unavailable")
        self.coordinator.switch_traffic = switch
        result = self.coordinator.advance(record.rollout_id)
        self.assertEqual(result.phase, RolloutPhase.ROLLED_BACK)
        self.assertEqual(calls, [("node-b", 2), ("node-a", 1)])

    def test_cleanup_failure_does_not_trigger_destructive_rollback(self):
        record = self.start()
        self.ready = True
        self.coordinator.advance(record.rollout_id)
        self.clock.advance(10)
        self.coordinator.stop_previous = lambda _record: (_ for _ in ()).throw(
            RuntimeError("old generation busy")
        )
        result = self.coordinator.advance(record.rollout_id)
        self.assertEqual(result.phase, RolloutPhase.SUCCEEDED)
        self.assertIn("old generation busy", result.cleanup_error)

    def test_same_node_rollout_uses_existing_node_agent_promotion(self):
        with self.assertRaisesRegex(RolloutError, "distinct target node"):
            self.coordinator.start(
                scope="project-a", workload_id="web",
                previous_generation=1, previous_node_id="node-a",
                target_generation=2, target_node_id="node-a",
                deploy=lambda: SimpleNamespace(status=SimpleNamespace(value="DISPATCHED")),
            )
        self.assertEqual(self.store.list(), ())

    def test_stateful_cross_node_rollout_is_rejected(self):
        with self.assertRaisesRegex(RolloutError, "stateful rollouts are disabled"):
            self.start(stateful=True)
        self.assertEqual(self.store.list(), ())

    def test_active_rollout_conflict_is_rejected(self):
        record = self.start()
        with self.assertRaises(RolloutConflictError):
            self.start()
        self.assertEqual(self.store.get(record.rollout_id).phase, RolloutPhase.WAITING_READINESS)

    def test_rollout_history_survives_store_restart(self):
        record = self.start()
        rollout_id = record.rollout_id
        self.store.close()
        self.store = RolloutStore(self.store_path)
        self.coordinator.store = self.store
        self.assertEqual(self.store.get(rollout_id).phase, RolloutPhase.WAITING_READINESS)
        events = self.store.events(rollout_id)
        self.assertEqual([item["phase"] for item in events], [
            "PREPARING", "WAITING_READINESS",
        ])


if __name__ == "__main__":
    unittest.main()
