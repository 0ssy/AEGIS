import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from control_plane.agent_commands import AgentCommand, AgentCommandInbox, AgentOperation
from control_plane.contracts import Ownership, ResourceRef
from control_plane.outbox import OutboxDispatcher
from control_plane.state import DesiredState, ResourceState
from control_plane.state_store import SQLiteStateRepository, StateRevisionConflict, OutboxLeaseError


NOW=datetime(2026,12,21,15,0,tzinfo=timezone.utc)

def command(**overrides):
    values=dict(
        target_node_id="node-a",workload_id="web",workload_generation=1,
        operation=AgentOperation.START_WORKLOAD,controller_id="controller-a",
        controller_epoch=4,idempotency_key="idem-1",correlation_id="trace-1",
        issued_at=(NOW-timedelta(seconds=1)).isoformat(),
        deadline=(NOW+timedelta(minutes=2)).isoformat(),
        payload={"artifact_id":"sha256:"+"a"*64,"runtime":"oci"},
        command_id="cmd-1",
    )
    values.update(overrides)
    return AgentCommand(**values)

class TestDurableCommandOutbox(unittest.TestCase):
    def setUp(self):
        self.repo=SQLiteStateRepository()
        self.inbox=AgentCommandInbox(local_node_id="node-a")
        self.repo.replace_desired(DesiredState(
            (ResourceState(ResourceRef("web","workload","local",Ownership.AEGIS,{"node_id":"node-a"}),{"generation":1}),),
            scope="project-a",observed_at=NOW.isoformat(),
        ))
    def tearDown(self):
        self.inbox.close()
        self.repo.close()
    def stage(self, cmd=None):
        return self.repo.enqueue_commands(
            "project-a",expected_desired_revision=1,expected_actual_revision=0,
            commands=(cmd or command(),),now=NOW,
        )

    def test_stages_command_atomically_against_state_revisions(self):
        self.assertEqual(self.stage(),("cmd-1",))
        row=self.repo.outbox_records("project-a")[0]
        self.assertEqual(row["status"],"PENDING")
        self.assertEqual(row["desired_revision"],1)

    def test_rejects_stale_state_revision_before_staging(self):
        with self.assertRaises(StateRevisionConflict):
            self.repo.enqueue_commands(
                "project-a",expected_desired_revision=0,expected_actual_revision=0,
                commands=(command(),),now=NOW,
            )
        self.assertEqual(self.repo.outbox_records(),())

    def test_staging_same_idempotency_identity_is_idempotent(self):
        self.assertEqual(self.stage(),("cmd-1",))
        refreshed=command(
            issued_at=(NOW+timedelta(seconds=5)).isoformat(),
            deadline=(NOW+timedelta(minutes=3)).isoformat(),
            correlation_id="new-trace",
        )
        self.assertEqual(self.stage(refreshed),("cmd-1",))
        self.assertEqual(len(self.repo.outbox_records()),1)

    def test_conflicting_command_identity_is_rejected(self):
        self.stage()
        changed=command(payload={"artifact_id":"sha256:"+"b"*64,"runtime":"oci"})
        with self.assertRaisesRegex(ValueError,"conflicts"):
            self.stage(changed)

    def test_claim_lease_and_acknowledgement(self):
        self.stage()
        leases=self.repo.claim_outbox("worker-a",now=NOW)
        self.assertEqual(len(leases),1)
        self.assertEqual(leases[0].attempts,1)
        self.repo.acknowledge_outbox("cmd-1","worker-a",now=NOW+timedelta(seconds=1))
        self.assertEqual(self.repo.outbox_records()[0]["status"],"DELIVERED")

    def test_expired_lease_can_be_reclaimed_by_another_worker(self):
        self.stage()
        first=self.repo.claim_outbox("worker-a",lease_seconds=5,now=NOW)
        second=self.repo.claim_outbox("worker-b",lease_seconds=5,now=NOW+timedelta(seconds=6))
        self.assertEqual(len(first),1)
        self.assertEqual(len(second),1)
        self.assertEqual(second[0].worker_id,"worker-b")
        with self.assertRaises(OutboxLeaseError):
            self.repo.acknowledge_outbox("cmd-1","worker-a",now=NOW+timedelta(seconds=7))
        self.repo.acknowledge_outbox("cmd-1","worker-b",now=NOW+timedelta(seconds=7))

    def test_transient_failure_retries_with_backoff(self):
        self.stage()
        self.repo.claim_outbox("worker-a",now=NOW)
        status=self.repo.release_outbox("cmd-1","worker-a","temporary failure",now=NOW)
        self.assertEqual(status,"PENDING")
        self.assertEqual(self.repo.claim_outbox("worker-b",now=NOW+timedelta(milliseconds=500)),())
        self.assertEqual(len(self.repo.claim_outbox("worker-b",now=NOW+timedelta(seconds=2))),1)

    def test_max_attempts_moves_command_to_dead_letter(self):
        self.stage()
        self.repo.claim_outbox("worker-a",now=NOW)
        status=self.repo.release_outbox("cmd-1","worker-a","permanent",max_attempts=1,now=NOW)
        self.assertEqual(status,"DEAD_LETTER")
        self.assertEqual(self.repo.claim_outbox("worker-b",now=NOW+timedelta(days=1)),())

    def test_file_backed_outbox_survives_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"state.sqlite3"
            first=SQLiteStateRepository(path)
            first.replace_desired(DesiredState(
                (ResourceState(ResourceRef("web","workload","local",Ownership.AEGIS,{"node_id":"node-a"}),{"generation":1}),),
                scope="project-a",observed_at=NOW.isoformat(),
            ))
            first.enqueue_commands("project-a",expected_desired_revision=1,expected_actual_revision=0,commands=(command(),),now=NOW)
            first.close()
            second=SQLiteStateRepository(path)
            try:
                lease=second.claim_outbox("worker",now=NOW)
                self.assertEqual(lease[0].command.command_id,"cmd-1")
            finally:
                second.close()

    def test_dispatcher_delivers_to_node_inbox_and_acknowledges_outbox(self):
        self.stage()
        dispatcher=OutboxDispatcher(
            self.repo,current_controller=lambda:("controller-a",4),clock=lambda:NOW
        )
        results=dispatcher.dispatch_once("worker-a",inbox_for_node=lambda node:self.inbox)
        self.assertEqual(results[0].status,"DELIVERED")
        self.assertEqual(len(self.inbox.pending()),1)
        self.assertEqual(self.repo.outbox_records()[0]["status"],"DELIVERED")
        self.assertEqual(dispatcher.dispatch_once("worker-a",inbox_for_node=lambda node:self.inbox),())

    def test_redelivery_after_dispatcher_crash_is_suppressed_by_node_inbox(self):
        self.stage()
        first=self.repo.claim_outbox("worker-a",lease_seconds=5,now=NOW)
        first_accept=self.inbox.accept(
            first[0].command,current_controller_id="controller-a",
            current_controller_epoch=4,now=NOW,
        )
        self.assertFalse(first_accept.duplicate)
        dispatcher=OutboxDispatcher(
            self.repo,current_controller=lambda:("controller-a",4),
            clock=lambda:NOW+timedelta(seconds=6),
        )
        result=dispatcher.dispatch_once(
            "worker-b",inbox_for_node=lambda node:self.inbox
        )
        self.assertEqual(result[0].status,"DELIVERED")
        self.assertTrue(result[0].duplicate)
        self.assertEqual(len(self.inbox.pending()),1)
        self.assertEqual(self.repo.outbox_records()[0]["status"],"DELIVERED")

    def test_expired_worker_cannot_release_reclaimed_lease(self):
        self.stage()
        self.repo.claim_outbox("worker-a",lease_seconds=5,now=NOW)
        self.repo.claim_outbox("worker-b",lease_seconds=5,now=NOW+timedelta(seconds=6))
        with self.assertRaises(OutboxLeaseError):
            self.repo.release_outbox(
                "cmd-1","worker-a","late failure",now=NOW+timedelta(seconds=7)
            )

    def test_stale_controller_command_is_dead_lettered(self):
        self.stage()
        dispatcher=OutboxDispatcher(
            self.repo,current_controller=lambda:("controller-a",5),clock=lambda:NOW
        )
        results=dispatcher.dispatch_once("worker-a",inbox_for_node=lambda node:self.inbox)
        self.assertEqual(results[0].status,"DEAD_LETTER")
        self.assertEqual(self.inbox.pending(),())

if __name__=="__main__": unittest.main()
