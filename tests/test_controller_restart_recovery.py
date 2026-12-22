import tempfile
import threading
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


NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)


def _seed_repository(path):
    repository = SQLiteStateRepository(path)
    repository.replace_desired(DesiredState(
        (ResourceState(
            ResourceRef(
                "web", "workload", "local", Ownership.AEGIS,
                {"node_id": "node-a"},
            ),
            {
                "generation": 1,
                "runtime": "oci",
                "artifact_id": "sha256:" + "a" * 64,
            },
        ),),
        scope="project-a",
        observed_at=NOW.isoformat(),
    ))
    return repository


def _service(controller_id, repository, scheduler, inbox, now):
    reconciler = ReconciliationController(
        repository, authorize=lambda resource, operation, kind: True,
        clock=lambda: now,
    )
    return ReconciliationService(
        controller_id=controller_id,
        repository=repository,
        scheduler=scheduler,
        reconciler=reconciler,
        inbox_for_node=lambda node_id: inbox,
        lease_seconds=30,
        clock=lambda: now,
    )


class TestControllerRestartRecoveryAcceptance(unittest.TestCase):
    def test_desired_state_scheduler_and_command_inbox_survive_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state_path = root / "state.sqlite"
            inbox_path = root / "node-inbox.sqlite"

            repository = _seed_repository(state_path)
            scheduler = DurableSchedulerStore(str(state_path))
            inbox = AgentCommandInbox(str(inbox_path), local_node_id="node-a")
            first = _service("controller-before-restart", repository, scheduler, inbox, NOW)
            try:
                first_result = first.run_once()
                self.assertEqual(len(first_result), 1)
                self.assertEqual(first_result[0].controller_epoch, 1)
                self.assertEqual(len(inbox.pending()), 1)
            finally:
                inbox.close()
                scheduler.close()
                repository.close()

            # Re-open every durable store as a fresh process would. The new
            # controller may take over only after the persisted lease expires.
            restarted_repository = SQLiteStateRepository(state_path)
            restarted_scheduler = DurableSchedulerStore(str(state_path))
            restarted_inbox = AgentCommandInbox(
                str(inbox_path), local_node_id="node-a"
            )
            successor_time = NOW + timedelta(seconds=31)
            successor = _service(
                "controller-after-restart",
                restarted_repository,
                restarted_scheduler,
                restarted_inbox,
                successor_time,
            )
            try:
                result = successor.run_once()
                lease = restarted_scheduler.current_controller_lease()
                self.assertEqual(lease.controller_id, "controller-after-restart")
                self.assertEqual(lease.epoch, 2)
                self.assertEqual(len(restarted_repository.list_scopes()), 1)
                # The successor must issue a fresh command under epoch 2.
                # The epoch-1 command remains durable for audit but is fenced
                # from execution by the node's current-controller check.
                pending = restarted_inbox.pending()
                self.assertEqual(len(pending), 2)
                self.assertEqual(
                    {command.controller_epoch for command in pending}, {1, 2}
                )
                self.assertEqual(len({command.command_id for command in pending}), 2)
                self.assertEqual(result[0].controller_epoch, 2)
            finally:
                restarted_inbox.close()
                restarted_scheduler.close()
                restarted_repository.close()

    def test_concurrent_controller_startup_has_exactly_one_lease_winner(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.sqlite"
            repository_a = _seed_repository(path)
            repository_b = SQLiteStateRepository(path)
            scheduler_a = DurableSchedulerStore(str(path))
            scheduler_b = DurableSchedulerStore(str(path))
            inbox = AgentCommandInbox(local_node_id="node-a")
            services = (
                _service("controller-a", repository_a, scheduler_a, inbox, NOW),
                _service("controller-b", repository_b, scheduler_b, inbox, NOW),
            )
            barrier = threading.Barrier(3)
            outcomes = []
            outcome_lock = threading.Lock()

            def start(service):
                barrier.wait()
                try:
                    service.run_once()
                    value = "leader"
                except LeaseBusyError:
                    value = "follower"
                with outcome_lock:
                    outcomes.append(value)

            workers = [
                threading.Thread(target=start, args=(service,))
                for service in services
            ]
            try:
                for worker in workers:
                    worker.start()
                barrier.wait()
                for worker in workers:
                    worker.join(timeout=15)
                self.assertTrue(all(not worker.is_alive() for worker in workers))
                self.assertEqual(sorted(outcomes), ["follower", "leader"])
                self.assertEqual(scheduler_a.current_controller_lease().epoch, 1)
            finally:
                inbox.close()
                scheduler_a.close()
                scheduler_b.close()
                repository_a.close()
                repository_b.close()


if __name__ == "__main__":
    unittest.main()

