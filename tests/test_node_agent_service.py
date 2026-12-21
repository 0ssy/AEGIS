import threading
import unittest
from datetime import datetime, timezone

from control_plane.agent_commands import AgentCommandInbox
from control_plane.node_agent import NodeAgent, NodeAgentService

NOW = datetime(2026, 12, 21, 18, 0, tzinfo=timezone.utc)


class FakeClock:
    def __init__(self):
        self.value = 100.0
    def __call__(self):
        return self.value
    def advance(self, seconds):
        self.value += seconds


class FakeRuntime:
    def list_managed_workloads(self, node_id):
        return ()
    def start(self, *args):
        return None
    def stop(self, *args):
        return None
    def restart(self, *args):
        return None
    def inspect(self, *args):
        return {}


class TestNodeAgentService(unittest.TestCase):
    def setUp(self):
        self.inbox = AgentCommandInbox(local_node_id="node-a")
        self.agent = NodeAgent(
            node_id="node-a",
            inbox=self.inbox,
            runtime=FakeRuntime(),
            current_controller=lambda: ("controller-a", 1),
            desired_generation=lambda workload_id: None,
            clock=lambda: NOW,
        )
        self.clock = FakeClock()
        self.sent = []
        self.errors = []
        self.service = NodeAgentService(
            agent=self.agent,
            heartbeat_sink=self.sent.append,
            poll_interval_seconds=1,
            heartbeat_interval_seconds=10,
            capabilities=("oci",),
            health_provider=lambda: {"healthy": True},
            monotonic=self.clock,
            on_error=lambda component, exc: self.errors.append((component, str(exc))),
        )

    def tearDown(self):
        self.inbox.close()

    def test_sends_immediate_heartbeat_then_respects_interval(self):
        self.service.tick()
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.sent[0].node_id, "node-a")
        self.assertEqual(self.sent[0].capabilities, ("oci",))
        self.clock.advance(9)
        self.service.tick()
        self.assertEqual(len(self.sent), 1)
        self.clock.advance(1)
        self.service.tick()
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(self.service.heartbeat_failures, 0)

    def test_heartbeat_failure_uses_exponential_backoff_but_polling_continues(self):
        attempts = []
        def fail(_heartbeat):
            attempts.append(self.clock())
            raise OSError("control plane unavailable")
        self.service.heartbeat_sink = fail
        self.service.tick()
        self.assertEqual(attempts, [100.0])
        self.assertEqual(self.service.heartbeat_failures, 1)
        self.clock.advance(9)
        self.service.tick()
        self.assertEqual(attempts, [100.0])
        self.clock.advance(1)
        self.service.tick()
        self.assertEqual(attempts, [100.0, 110.0])
        self.assertEqual(self.service.heartbeat_failures, 2)
        self.clock.advance(19)
        self.service.tick()
        self.assertEqual(len(attempts), 2)
        self.clock.advance(1)
        self.service.tick()
        self.assertEqual(len(attempts), 3)
        self.assertEqual([name for name, _ in self.errors], ["heartbeat"] * 3)

    def test_invalid_health_provider_is_reported_and_retried(self):
        self.service.health_provider = lambda: None
        self.service.tick()
        self.assertEqual(self.sent, [])
        self.assertEqual(self.errors[0][0], "heartbeat")
        self.assertIn("mapping", self.errors[0][1])

    def test_non_finite_intervals_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "finite and positive"):
            NodeAgentService(
                agent=self.agent, heartbeat_sink=self.sent.append,
                poll_interval_seconds=float("nan"),
            )
        with self.assertRaisesRegex(ValueError, "finite and positive"):
            NodeAgentService(
                agent=self.agent, heartbeat_sink=self.sent.append,
                max_retry_seconds=float("inf"),
            )

    def test_stop_method_signals_an_external_supervisor_event(self):
        external_stop = threading.Event()
        def stop_from_heartbeat(_heartbeat):
            self.service.stop()
        self.service.heartbeat_sink = stop_from_heartbeat
        worker = threading.Thread(
            target=self.service.run_forever, kwargs={"stop_event": external_stop}
        )
        worker.start()
        worker.join(timeout=2)
        self.assertFalse(worker.is_alive())
        self.assertTrue(external_stop.is_set())

    def test_only_one_tick_runs_at_a_time(self):
        self.assertEqual(self.service.tick(), ())
        self.assertEqual(len(self.sent), 1)


if __name__ == "__main__":
    unittest.main()
