import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from control_plane.agent_commands import AgentCommandInbox
from control_plane.contracts import Ownership, ResourceRef
from control_plane.durable_scheduler import DurableSchedulerStore, LeaseBusyError
from control_plane.reconciliation_controller import ReconciliationController
from control_plane.reconciliation_service import ReconciliationService
from control_plane.state import DesiredState, ResourceState
from control_plane.state_store import SQLiteStateRepository

NOW=datetime(2026,12,21,16,0,tzinfo=timezone.utc)

class TestReconciliationService(unittest.TestCase):
    def test_service_renews_lease_and_delivers_reconciliation_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"aegis.sqlite3"
            repo=SQLiteStateRepository(path)
            scheduler=DurableSchedulerStore(str(path))
            inbox=AgentCommandInbox(local_node_id="node-a")
            try:
                repo.replace_desired(DesiredState(
                    (ResourceState(
                        ResourceRef("web","workload","local",Ownership.AEGIS,{"node_id":"node-a"}),
                        {"generation":1,"runtime":"oci","artifact_id":"sha256:"+"a"*64},
                    ),),scope="project-a",observed_at=NOW.isoformat(),
                ))
                reconciler=ReconciliationController(
                    repo,authorize=lambda resource,operation,kind:True,clock=lambda:NOW
                )
                service=ReconciliationService(
                    controller_id="controller-a",repository=repo,scheduler=scheduler,
                    reconciler=reconciler,inbox_for_node=lambda node:inbox,
                    lease_seconds=30,clock=lambda:NOW,
                )
                results=service.run_once()
                self.assertEqual(len(results),1)
                self.assertEqual(results[0].controller_epoch,1)
                self.assertEqual(results[0].deliveries[0].status,"DELIVERED")
                self.assertEqual(len(inbox.pending()),1)
                second=service.run_once()
                self.assertEqual(second[0].deliveries,())
                self.assertEqual(scheduler.current_controller_lease().epoch,1)
            finally:
                inbox.close()
                scheduler.close()
                repo.close()

    def test_only_one_controller_instance_holds_live_lease(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"aegis.sqlite3"
            repo=SQLiteStateRepository(path)
            scheduler=DurableSchedulerStore(str(path))
            inbox=AgentCommandInbox(local_node_id="node-a")
            reconciler=ReconciliationController(repo,clock=lambda:NOW)
            first=ReconciliationService(
                controller_id="controller-a",repository=repo,scheduler=scheduler,
                reconciler=reconciler,inbox_for_node=lambda node:inbox,
                lease_seconds=30,clock=lambda:NOW,
            )
            second=ReconciliationService(
                controller_id="controller-b",repository=repo,scheduler=scheduler,
                reconciler=reconciler,inbox_for_node=lambda node:inbox,
                lease_seconds=30,clock=lambda:NOW,
            )
            try:
                first.run_once()
                with self.assertRaises(LeaseBusyError):
                    second.run_once()
            finally:
                inbox.close()
                scheduler.close()
                repo.close()

    def test_expired_leader_lease_advances_epoch_for_new_controller(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"aegis.sqlite3"
            repo=SQLiteStateRepository(path)
            scheduler=DurableSchedulerStore(str(path))
            inbox=AgentCommandInbox(local_node_id="node-a")
            try:
                first=ReconciliationService(
                    controller_id="controller-a",repository=repo,scheduler=scheduler,
                    reconciler=ReconciliationController(repo,clock=lambda:NOW),
                    inbox_for_node=lambda node:inbox,lease_seconds=5,clock=lambda:NOW,
                )
                second=ReconciliationService(
                    controller_id="controller-b",repository=repo,scheduler=scheduler,
                    reconciler=ReconciliationController(repo,clock=lambda:NOW+timedelta(seconds=6)),
                    inbox_for_node=lambda node:inbox,lease_seconds=5,
                    clock=lambda:NOW+timedelta(seconds=6),
                )
                first.run_once()
                second.run_once()
                lease=scheduler.current_controller_lease()
                self.assertEqual(lease.controller_id,"controller-b")
                self.assertEqual(lease.epoch,2)
            finally:
                inbox.close()
                scheduler.close()
                repo.close()

    def test_controller_epoch_survives_database_close_and_process_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "durable-controller.sqlite"
            repository = SQLiteStateRepository(str(path))
            scheduler = DurableSchedulerStore(str(path))
            inbox = AgentCommandInbox(local_node_id="node-a")
            first = ReconciliationService(
                controller_id="controller-before-restart",
                repository=repository,
                scheduler=scheduler,
                reconciler=ReconciliationController(repository, clock=lambda: NOW),
                inbox_for_node=lambda node: inbox,
                lease_seconds=5,
                clock=lambda: NOW,
            )
            try:
                first.run_once()
                lease = scheduler.current_controller_lease()
                self.assertEqual(lease.epoch, 1)
            finally:
                inbox.close()
                scheduler.close()
                repository.close()

            # Reopen both SQLite stores as a new process would. The new leader
            # can acquire only after expiry and must advance the fencing epoch.
            repository = SQLiteStateRepository(str(path))
            scheduler = DurableSchedulerStore(str(path))
            inbox = AgentCommandInbox(local_node_id="node-a")
            try:
                restarted = ReconciliationService(
                    controller_id="controller-after-restart",
                    repository=repository,
                    scheduler=scheduler,
                    reconciler=ReconciliationController(
                        repository, clock=lambda: NOW + timedelta(seconds=6)
                    ),
                    inbox_for_node=lambda node: inbox,
                    lease_seconds=5,
                    clock=lambda: NOW + timedelta(seconds=6),
                )
                restarted.run_once()
                lease = scheduler.current_controller_lease()
                self.assertEqual(lease.controller_id, "controller-after-restart")
                self.assertEqual(lease.epoch, 2)
            finally:
                inbox.close()
                scheduler.close()
                repository.close()

if __name__=="__main__": unittest.main()
