from datetime import datetime, timedelta, timezone
import tempfile
import unittest
from pathlib import Path

from control_plane.fleet import FleetAcknowledgementReceiver, FleetHeartbeatReceiver, NodeFleet, NodeFleetMonitor
from control_plane.node_store import NodeStateStore
from control_plane.nodes import NodeCapabilities, NodeHealth, NodeTrustState
from control_plane.remote_agent_transport import (
    NodeHeartbeat, SignedAcknowledgementEnvelope, SignedHeartbeatEnvelope,
)
from control_plane.agent_commands import AgentCommandAcknowledgement, AcknowledgementStatus
from control_plane.secure_transport import AgentCredential, InMemoryCredentialProvider


class _Receiver:
    def __init__(self):
        self.calls = 0

    def receive(self, envelope):
        self.calls += 1
        identity = getattr(envelope, "heartbeat", None)
        if identity is None:
            identity = envelope.acknowledgement
        return {"accepted": True, "node_id": identity.node_id}


class NodeFleetTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = NodeStateStore(Path(self.temp.name) / "nodes.json")
        self.fleet = NodeFleet(self.store)
        self.secret = b"node-secret-for-test-only"
        self.credentials = InMemoryCredentialProvider()
        self.credentials.put(AgentCredential("node-a", "key-1", self.secret))
        self.receiver = _Receiver()
        self.envelope = SignedHeartbeatEnvelope(
            heartbeat=NodeHeartbeat(
                node_id="node-a", sent_at=datetime.now(timezone.utc).isoformat(),
                capabilities=("oci",), health={
                    "runtime": "ok",
                    "resource_usage": {
                        "cpu_count": 4,
                        "cpu_load_1m": 0.5,
                        "memory_total_mb": 8192,
                        "memory_available_mb": 4096,
                        "disk_total_gb": 100.0,
                        "disk_available_gb": 60.0,
                        "observed_at": datetime.now(timezone.utc).isoformat(),
                    },
                }, actual_states=(),
            ),
            key_id="key-1", nonce="nonce", message_id="message",
            sequence=1, signature="signature",
        )

    def tearDown(self):
        self.temp.cleanup()

    def _register_and_approve(self):
        self.fleet.register(
            node_id="node-a", credential_secret=self.secret,
            capabilities=NodeCapabilities(
                operating_system="linux", architecture="x86_64",
                cpu_cores=4, memory_mb=8192, disk_gb=100, runtimes=("oci",),
            ),
        )
        self.fleet.approve("node-a")

    def test_pending_node_cannot_publish_heartbeat(self):
        self.fleet.register(
            node_id="node-a", credential_secret=self.secret,
            capabilities=NodeCapabilities(operating_system="linux"),
        )
        with self.assertRaises(PermissionError):
            self.fleet.receive_heartbeat(
                self.envelope, credentials=self.credentials, receiver=self.receiver,
            )
        self.assertEqual(self.receiver.calls, 0)

    def test_credential_fingerprint_must_match_registration(self):
        self.fleet.register(
            node_id="node-a", credential_secret=b"different-secret",
            capabilities=NodeCapabilities(operating_system="linux"),
        )
        self.fleet.approve("node-a")
        with self.assertRaises(PermissionError):
            self.fleet.receive_heartbeat(
                self.envelope, credentials=self.credentials, receiver=self.receiver,
            )
        self.assertEqual(self.receiver.calls, 0)

    def test_trusted_matching_node_can_publish_heartbeat(self):
        self._register_and_approve()
        result = self.fleet.receive_heartbeat(
            self.envelope, credentials=self.credentials, receiver=self.receiver,
        )
        self.assertTrue(result["accepted"])
        self.assertEqual(self.fleet.get("node-a").health, NodeHealth.ONLINE)
        self.assertEqual(self.receiver.calls, 1)
        usage = self.fleet.get("node-a").metadata["resource_usage"]
        self.assertEqual(usage["cpu_count"], 4)
        self.assertEqual(usage["memory_available_mb"], 4096)

    def test_revoked_node_cannot_publish_heartbeat(self):
        self._register_and_approve()
        self.fleet.revoke("node-a")
        with self.assertRaises(PermissionError):
            self.fleet.receive_heartbeat(
                self.envelope, credentials=self.credentials, receiver=self.receiver,
            )
        self.assertEqual(self.receiver.calls, 0)

    def test_resource_usage_metadata_survives_fleet_restart(self):
        self._register_and_approve()
        self.fleet.receive_heartbeat(
            self.envelope, credentials=self.credentials, receiver=self.receiver,
        )
        reopened = NodeFleet(self.store)
        usage = reopened.get("node-a").metadata["resource_usage"]
        self.assertEqual(usage["cpu_count"], 4)
        self.assertEqual(usage["disk_available_gb"], 60.0)

    def test_stale_trusted_nodes_are_marked_offline(self):
        self._register_and_approve()
        self.fleet.receive_heartbeat(
            self.envelope, credentials=self.credentials, receiver=self.receiver,
        )
        stale_at = datetime.now(timezone.utc) + timedelta(seconds=2)
        self.assertEqual(
            self.fleet.mark_stale_offline(timeout_seconds=1, now=stale_at),
            ("node-a",),
        )
        self.assertEqual(self.fleet.get("node-a").health, NodeHealth.OFFLINE)

    def test_membership_and_revocation_survive_restart(self):
        self._register_and_approve()
        reopened = NodeFleet(self.store)
        self.assertEqual(reopened.get("node-a").trust_state, NodeTrustState.TRUSTED)
        reopened.revoke("node-a")
        reopened_again = NodeFleet(self.store)
        self.assertEqual(reopened_again.get("node-a").trust_state, NodeTrustState.REVOKED)


    def test_http_receiver_adapter_enforces_fleet_trust(self):
        self.fleet.register(
            node_id="node-a", credential_secret=self.secret,
            capabilities=NodeCapabilities(operating_system="linux"),
        )
        adapter = FleetHeartbeatReceiver(
            fleet=self.fleet, credentials=self.credentials, receiver=self.receiver,
        )
        with self.assertRaises(PermissionError):
            adapter.receive(self.envelope)
        self.assertEqual(self.receiver.calls, 0)
        self.fleet.approve("node-a")
        self.assertTrue(adapter.receive(self.envelope)["accepted"])

    def test_monitor_reports_nodes_transitioned_offline(self):
        self._register_and_approve()
        self.fleet.receive_heartbeat(
            self.envelope, credentials=self.credentials, receiver=self.receiver,
        )
        reported = []
        monitor = NodeFleetMonitor(
            self.fleet, heartbeat_timeout_seconds=1,
            on_offline=reported.append,
        )
        stale_at = datetime.now(timezone.utc) + timedelta(seconds=2)
        self.assertEqual(monitor.run_once(now=stale_at), ("node-a",))
        self.assertEqual(reported, ["node-a"])

    def test_monitor_rejects_non_finite_intervals(self):
        with self.assertRaises(ValueError):
            NodeFleetMonitor(self.fleet, interval_seconds=float("inf"))


    def test_acknowledgement_adapter_rejects_untrusted_node(self):
        self.fleet.register(
            node_id="node-a", credential_secret=self.secret,
            capabilities=NodeCapabilities(operating_system="linux"),
        )
        ack = AgentCommandAcknowledgement(
            command_id="cmd-1", node_id="node-a", workload_id="web",
            workload_generation=1, controller_epoch=1,
            status=AcknowledgementStatus.SUCCEEDED,
            acknowledged_at=datetime.now(timezone.utc).isoformat(),
            correlation_id="trace-1",
        )
        envelope = SignedAcknowledgementEnvelope(
            acknowledgement=ack, key_id="key-1", nonce="n",
            message_id="m", sequence=1, signature="sig",
        )
        adapter = FleetAcknowledgementReceiver(
            fleet=self.fleet, credentials=self.credentials, receiver=self.receiver,
        )
        with self.assertRaises(PermissionError):
            adapter.receive(envelope)
        self.assertEqual(self.receiver.calls, 0)
        self.fleet.approve("node-a")
        self.assertTrue(adapter.receive(envelope)["accepted"])
        self.assertEqual(self.receiver.calls, 1)

    def test_revoked_node_cannot_submit_acknowledgements(self):
        self._register_and_approve()
        self.fleet.revoke("node-a")
        ack = AgentCommandAcknowledgement(
            command_id="cmd-2", node_id="node-a", workload_id="web",
            workload_generation=1, controller_epoch=1,
            status=AcknowledgementStatus.FAILED,
            acknowledged_at=datetime.now(timezone.utc).isoformat(),
            correlation_id="trace-2",
        )
        envelope = SignedAcknowledgementEnvelope(
            acknowledgement=ack, key_id="key-1", nonce="n2",
            message_id="m2", sequence=2, signature="sig",
        )
        adapter = FleetAcknowledgementReceiver(
            fleet=self.fleet, credentials=self.credentials, receiver=self.receiver,
        )
        with self.assertRaises(PermissionError):
            adapter.receive(envelope)
        self.assertEqual(self.receiver.calls, 0)


if __name__ == "__main__":
    unittest.main()
