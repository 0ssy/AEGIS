import tempfile
import unittest
from pathlib import Path
from datetime import datetime, timezone

from control_plane import SQLiteStateRepository as PublicSQLiteStateRepository
from control_plane.contracts import Ownership, ResourceRef
from control_plane.state import ActualState, DesiredState, ResourceState
from control_plane.state_store import SQLiteStateRepository, StateRevisionConflict


class TestSQLiteStateRepository(unittest.TestCase):
    def test_repository_is_exported_from_control_plane(self):
        self.assertIs(PublicSQLiteStateRepository, SQLiteStateRepository)

    def setUp(self):
        self.now = datetime(2026, 12, 21, 13, 0, tzinfo=timezone.utc).isoformat()
        self.repository = SQLiteStateRepository()
    def tearDown(self):
        self.repository.close()
    def ref(self, resource_id, ownership=Ownership.AEGIS):
        return ResourceRef(resource_id, "workload", "local", ownership, {"zone":"test"})
    def desired(self, *items, scope="project-a"):
        return DesiredState(tuple(items), scope=scope, observed_at=self.now)
    def actual(self, *items, scope="project-a"):
        return ActualState(tuple(items), scope=scope, observed_at=self.now)

    def test_desired_and_actual_snapshots_persist_and_reconcile(self):
        self.repository.replace_desired(self.desired(
            ResourceState(self.ref("web"), {"image":"sha256:a","replicas":2}),
            ResourceState(self.ref("worker"), {"replicas":1}),
        ))
        self.repository.record_actual(self.actual(
            ResourceState(self.ref("web"), {"image":"sha256:a","replicas":1}),
            ResourceState(self.ref("old"), {"replicas":1}),
        ))
        snapshot = self.repository.load_snapshot("project-a")
        self.assertEqual(len(snapshot.desired.resources),2)
        self.assertEqual(len(snapshot.actual.resources),2)
        self.assertEqual([d.kind for d in self.repository.reconcile("project-a")],
                         ["UNEXPECTED","CHANGED","MISSING"])

    def test_revisions_increment_only_when_snapshot_changes(self):
        desired=self.desired(ResourceState(self.ref("web"),{"replicas":1}))
        self.assertEqual(self.repository.replace_desired(desired),1)
        self.assertEqual(self.repository.replace_desired(desired),1)
        changed=self.desired(ResourceState(self.ref("web"),{"replicas":2}))
        self.assertEqual(self.repository.replace_desired(changed),2)
        self.assertEqual(self.repository.revisions("project-a").desired_revision,2)

    def test_stale_expected_revision_is_rejected(self):
        self.repository.replace_desired(self.desired(ResourceState(self.ref("web"),{"replicas":1})))
        with self.assertRaises(StateRevisionConflict):
            self.repository.replace_desired(
                self.desired(ResourceState(self.ref("web"),{"replicas":2})),
                expected_revision=0,
            )

    def test_desired_and_actual_revisions_are_independent(self):
        self.repository.replace_desired(self.desired(ResourceState(self.ref("web"),{"replicas":1})))
        self.repository.record_actual(self.actual(ResourceState(self.ref("web"),{"replicas":1})))
        revision=self.repository.revisions("project-a")
        self.assertEqual(revision.desired_revision,1)
        self.assertEqual(revision.actual_revision,1)
        self.assertEqual(self.repository.replace_desired(self.desired(ResourceState(self.ref("web"),{"replicas":2}))),2)
        revision=self.repository.revisions("project-a")
        self.assertEqual(revision.desired_revision,2)
        self.assertEqual(revision.actual_revision,1)

    def test_empty_snapshot_removes_previous_scope_resources(self):
        self.repository.replace_desired(self.desired(ResourceState(self.ref("web"),{"replicas":1})))
        self.repository.replace_desired(self.desired())
        self.assertEqual(self.repository.load_snapshot("project-a").desired.resources,())

    def test_duplicate_resource_identity_is_rejected(self):
        with self.assertRaisesRegex(ValueError,"duplicate"):
            self.repository.replace_desired(self.desired(
                ResourceState(self.ref("web"),{"replicas":1}),
                ResourceState(self.ref("web"),{"replicas":2}),
            ))

    def test_file_backed_repository_survives_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"state.sqlite3"
            first=SQLiteStateRepository(path)
            first.replace_desired(self.desired(ResourceState(self.ref("web"),{"replicas":3})))
            first.record_actual(self.actual(ResourceState(self.ref("web"),{"replicas":2})))
            first.close()
            second=SQLiteStateRepository(path)
            try:
                snapshot=second.load_snapshot("project-a")
                self.assertEqual(snapshot.desired.resources[0].spec,{"replicas":3})
                self.assertEqual(snapshot.actual.resources[0].spec,{"replicas":2})
                self.assertEqual(snapshot.revision.desired_revision,1)
                self.assertEqual(snapshot.revision.actual_revision,1)
            finally:
                second.close()

    def test_rejects_naive_timestamps(self):
        state=DesiredState(scope="project-a",observed_at="2026-12-21T13:00:00")
        with self.assertRaisesRegex(ValueError,"timezone"):
            self.repository.replace_desired(state)


if __name__ == "__main__":
    unittest.main()
