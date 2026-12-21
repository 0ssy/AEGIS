import unittest
from datetime import datetime, timedelta, timezone

from control_plane.agent_commands import AgentCommand, AgentOperation, AgentCommandAcknowledgement, AcknowledgementStatus
from control_plane.contracts import Ownership, ResourceRef
from control_plane.state import DesiredState, ResourceState
from control_plane.state_store import SQLiteStateRepository

NOW=datetime(2026,12,21,17,30,tzinfo=timezone.utc)

class TestAgentAcknowledgementPersistence(unittest.TestCase):
    def setUp(self):
        self.repository=SQLiteStateRepository()
        self.repository.replace_desired(DesiredState(
            (ResourceState(ResourceRef("web","workload","local",Ownership.AEGIS,{"node_id":"node-a"}),{"generation":1}),),
            scope="project-a",observed_at=NOW.isoformat(),
        ))
        self.command=AgentCommand(
            target_node_id="node-a",workload_id="web",workload_generation=1,
            operation=AgentOperation.START_WORKLOAD,controller_id="controller-a",
            controller_epoch=4,idempotency_key="idem-1",correlation_id="trace-1",
            issued_at=(NOW-timedelta(seconds=1)).isoformat(),
            deadline=(NOW+timedelta(minutes=2)).isoformat(),
            payload={"artifact_id":"sha256:"+"a"*64,"runtime":"oci"},
            command_id="cmd-1",
        )
        self.repository.enqueue_commands(
            "project-a",expected_desired_revision=1,expected_actual_revision=0,
            commands=(self.command,),now=NOW,
        )
    def tearDown(self): self.repository.close()
    def ack(self,**overrides):
        values=dict(
            command_id="cmd-1",node_id="node-a",workload_id="web",
            workload_generation=1,controller_epoch=4,
            status=AcknowledgementStatus.SUCCEEDED,
            acknowledged_at=NOW.isoformat(),correlation_id="trace-1",
        )
        values.update(overrides)
        return AgentCommandAcknowledgement(**values)

    def test_persists_matching_terminal_acknowledgement_idempotently(self):
        ack=self.ack()
        self.assertTrue(self.repository.record_agent_acknowledgement(ack,now=NOW))
        self.assertFalse(self.repository.record_agent_acknowledgement(ack,now=NOW))
        rows=self.repository.agent_acknowledgements("project-a")
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["status"],"SUCCEEDED")

    def test_rejects_acknowledgement_for_unknown_command(self):
        with self.assertRaises(KeyError):
            self.repository.record_agent_acknowledgement(
                self.ack(command_id="unknown"),now=NOW
            )

    def test_rejects_mismatched_node_or_correlation(self):
        with self.assertRaises(PermissionError):
            self.repository.record_agent_acknowledgement(
                self.ack(node_id="node-b"),now=NOW
            )
        with self.assertRaises(PermissionError):
            self.repository.record_agent_acknowledgement(
                self.ack(correlation_id="other-trace"),now=NOW
            )

    def test_rejects_conflicting_terminal_outcome(self):
        self.repository.record_agent_acknowledgement(self.ack(),now=NOW)
        with self.assertRaisesRegex(ValueError,"conflicting"):
            self.repository.record_agent_acknowledgement(
                self.ack(status=AcknowledgementStatus.FAILED),now=NOW
            )

    def test_rejects_nonterminal_acknowledgement(self):
        with self.assertRaisesRegex(ValueError,"terminal"):
            self.repository.record_agent_acknowledgement(
                self.ack(status=AcknowledgementStatus.ACCEPTED),now=NOW
            )

if __name__=="__main__": unittest.main()
