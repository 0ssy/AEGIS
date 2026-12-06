import unittest

from control_plane import ActualState, DesiredState, Ownership, ResourceRef, ResourceState, reconcile


class TestReconciliation(unittest.TestCase):
    def setUp(self):
        self.web = ResourceRef(
            "web-1",
            "service",
            provider="local",
            ownership=Ownership.AEGIS,
        )
        self.worker = ResourceRef(
            "worker-1",
            "service",
            provider="local",
            ownership=Ownership.AEGIS,
        )
        self.database = ResourceRef(
            "db-1",
            "database",
            provider="local",
            ownership=Ownership.EXTERNAL,
        )

    def test_reconcile_classifies_missing_changed_unexpected_and_in_sync(self):
        desired = DesiredState(
            scope="project-a",
            resources=(
                ResourceState(self.web, {"replicas": 2}),
                ResourceState(self.worker, {"replicas": 1}),
            ),
        )
        actual = ActualState(
            scope="project-a",
            resources=(
                ResourceState(self.web, {"replicas": 3}),
                ResourceState(self.database, {"engine": "sqlite"}),
            ),
        )

        drift = reconcile(desired, actual)

        self.assertEqual([item.kind for item in drift], ["UNEXPECTED", "CHANGED", "MISSING"])
        self.assertEqual([item.resource.resource_id for item in drift], ["db-1", "web-1", "worker-1"])
        self.assertTrue(all(item.is_drifted for item in drift))

    def test_reconcile_reports_in_sync_resources(self):
        desired = DesiredState(
            resources=(ResourceState(self.web, {"replicas": 2}),),
        )
        actual = ActualState(
            resources=(ResourceState(self.web, {"replicas": 2}),),
        )

        drift = reconcile(desired, actual)

        self.assertEqual(len(drift), 1)
        self.assertEqual(drift[0].kind, "IN_SYNC")
        self.assertFalse(drift[0].is_drifted)
        self.assertEqual(drift[0].desired, drift[0].actual)

    def test_reconcile_rejects_different_scopes(self):
        with self.assertRaises(ValueError):
            reconcile(DesiredState(scope="a"), ActualState(scope="b"))

    def test_state_envelopes_have_version_and_ids(self):
        desired = DesiredState()
        actual = ActualState()

        self.assertEqual(desired.contract_version, "1.1")
        self.assertEqual(actual.contract_version, "1.1")
        self.assertTrue(desired.state_id)
        self.assertTrue(actual.state_id)


if __name__ == "__main__":
    unittest.main()
