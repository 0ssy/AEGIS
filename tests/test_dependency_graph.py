import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from intelligence.operations_intelligence import (
    IntelligenceError,
    OperationalEvidenceStore,
)


class DependencyGraphTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = OperationalEvidenceStore(
            str(Path(self.tmp.name) / "operations.sqlite")
        )

    def tearDown(self):
        self.tmp.cleanup()

    def evidence(self, subject, dependent, dependency):
        return self.store.record(
            subject,
            "dependency",
            {
                "dependent": dependent,
                "dependency": dependency,
                "source": "operator-declared",
            },
        )

    def test_graph_and_transitive_impact_trace_are_evidence_linked(self):
        subject = "project/acme"
        api_db = self.evidence(subject, "api", "database")
        db_storage = self.evidence(subject, "database", "storage")
        self.assertTrue(self.store.add_dependency(subject, "api", "database", api_db))
        self.assertTrue(self.store.add_dependency(subject, "database", "storage", db_storage))

        graph = self.store.dependency_graph(subject)
        self.assertEqual(graph["nodes"], ["api", "database", "storage"])
        self.assertEqual(len(graph["edges"]), 2)
        self.assertEqual(
            {edge["evidence_id"] for edge in graph["edges"]},
            {api_db, db_storage},
        )

        impact = self.store.trace_impacted(subject, ["storage"])
        self.assertEqual(
            [item["service"] for item in impact["impacted_services"]],
            ["database", "api"],
        )
        api_impact = impact["impacted_services"][1]
        self.assertEqual(api_impact["dependency_path"], ["api", "database", "storage"])
        self.assertEqual(api_impact["evidence_ids"], [api_db, db_storage])
        self.assertEqual(impact["authority"], "ADVISORY_ONLY")

    def test_cycle_creation_is_rejected(self):
        subject = "project/acme"
        first = self.evidence(subject, "api", "database")
        second = self.evidence(subject, "database", "storage")
        third = self.evidence(subject, "storage", "api")
        self.store.add_dependency(subject, "api", "database", first)
        self.store.add_dependency(subject, "database", "storage", second)
        with self.assertRaisesRegex(IntelligenceError, "cycle"):
            self.store.add_dependency(subject, "storage", "api", third)

    def test_concurrent_opposite_edges_cannot_create_a_cycle(self):
        subject = "project/concurrent"
        forward = self.evidence(subject, "api", "database")
        reverse = self.evidence(subject, "database", "api")

        def add(dependent, dependency, evidence_id):
            try:
                return self.store.add_dependency(
                    subject, dependent, dependency, evidence_id
                )
            except IntelligenceError:
                return False

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(
                lambda args: add(*args),
                (
                    ("api", "database", forward),
                    ("database", "api", reverse),
                ),
            ))
        self.assertEqual(sum(bool(result) for result in results), 1)
        self.assertEqual(len(self.store.dependency_graph(subject)["edges"]), 1)

    def test_dependency_requires_matching_evidence_for_same_subject(self):
        evidence_id = self.evidence("project-a", "api", "database")
        with self.assertRaises(IntelligenceError):
            self.store.add_dependency("project-b", "api", "database", evidence_id)

        mismatched = self.evidence("project-a", "api", "cache")
        with self.assertRaises(IntelligenceError):
            self.store.add_dependency("project-a", "api", "database", mismatched)

        health = self.store.record("project-a", "health", {"status": "healthy"})
        with self.assertRaises(IntelligenceError):
            self.store.add_dependency("project-a", "api", "database", health)

    def test_duplicate_edge_is_idempotent_only_with_same_evidence(self):
        subject = "project/acme"
        evidence_id = self.evidence(subject, "api", "database")
        second_evidence_id = self.evidence(subject, "api", "database")
        self.assertTrue(self.store.add_dependency(subject, "api", "database", evidence_id))
        self.assertFalse(self.store.add_dependency(subject, "api", "database", evidence_id))
        with self.assertRaisesRegex(IntelligenceError, "different evidence"):
            self.store.add_dependency(subject, "api", "database", second_evidence_id)

    def test_graph_read_fails_if_source_evidence_was_tampered(self):
        subject = "project/acme"
        evidence_id = self.evidence(subject, "api", "database")
        self.store.add_dependency(subject, "api", "database", evidence_id)
        with self.store._connect() as db:
            db.execute("DROP TRIGGER operational_evidence_no_update")
            db.execute(
                "UPDATE operational_evidence SET payload_json=? WHERE evidence_id=?",
                ('{"dependent":"api","dependency":"cache"}', evidence_id),
            )
        with self.assertRaisesRegex(IntelligenceError, "integrity"):
            self.store.dependency_graph(subject)

    def test_evidence_and_dependency_edges_are_append_only(self):
        subject = "project/immutable"
        evidence_id = self.evidence(subject, "api", "database")
        self.store.add_dependency(subject, "api", "database", evidence_id)
        with self.store._connect() as db:
            with self.assertRaisesRegex(Exception, "append-only"):
                db.execute(
                    "UPDATE operational_evidence SET payload_json=? WHERE evidence_id=?",
                    ("{}", evidence_id),
                )
            with self.assertRaisesRegex(Exception, "append-only"):
                db.execute(
                    "DELETE FROM service_dependencies WHERE subject=?",
                    (subject,),
                )

    def test_invalid_impact_request_is_rejected(self):
        with self.assertRaises(ValueError):
            self.store.trace_impacted("project/acme", [])
        with self.assertRaises(ValueError):
            self.store.trace_impacted("project/acme", ["api", ""])


if __name__ == "__main__":
    unittest.main()
