import tempfile
import unittest
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from control_plane.authorization import AuthorizationStore, AuthorizationError


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = AuthorizationStore(str(Path(self.tmp.name) / "iam.sqlite"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_scoped_role(self):
        self.store.bind_role("root", "alice", "developer", "project/p1/*")
        self.assertTrue(self.store.authorize("alice", "builds.run", "project/p1/builds").allowed)
        self.assertFalse(self.store.authorize("alice", "builds.run", "project/p2/builds").allowed)

    def test_viewer_cannot_deploy(self):
        self.store.bind_role("root", "bob", "viewer", "project/p1/*")
        with self.assertRaises(AuthorizationError):
            self.store.require("bob", "deployments.write", "project/p1/service/api")

    def test_revocation(self):
        self.store.bind_role("root", "alice", "operator", "org/acme/*")
        self.assertTrue(self.store.authorize("alice", "nodes.manage", "org/acme/node/n1").allowed)
        self.assertTrue(self.store.revoke_role("root", "alice", "operator", "org/acme/*"))
        self.assertFalse(self.store.authorize("alice", "nodes.manage", "org/acme/node/n1").allowed)

    def test_hash_chain_and_append_only(self):
        self.store.bind_role("root", "alice", "viewer", "*")
        self.store.authorize("alice", "telemetry.read", "org/acme")
        self.assertTrue(self.store.verify_audit_chain())
        with self.store._connect() as db:
            with self.assertRaises(Exception):
                db.execute("DELETE FROM audit_events")

    def test_hash_chain_verification_checks_events_beyond_10000(self):
        # The previous verifier silently checked only the first 10,000 rows.
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for index in range(10005):
                self.store._append(
                    db, "system", "test.event", f"resource/{index}", "SUCCESS",
                    {"index": index},
                )
        self.assertTrue(self.store.verify_audit_chain())

        # Simulate an offline database editor bypassing append-only triggers.
        with self.store._connect() as db:
            db.execute("DROP TRIGGER audit_no_update")
            db.execute(
                "UPDATE audit_events SET details_json=? WHERE sequence=10005",
                ('{"index":-1}',),
            )
        self.assertFalse(self.store.verify_audit_chain())

    def test_hash_chain_verification_fails_closed_on_malformed_event_json(self):
        self.store.bind_role("root", "alice", "viewer", "*")
        with self.store._connect() as db:
            db.execute("DROP TRIGGER audit_no_update")
            db.execute(
                "UPDATE audit_events SET details_json=? WHERE sequence=1",
                ("{malformed",),
            )
        self.assertFalse(self.store.verify_audit_chain())

    def test_audit_event_cursor_pagination(self):
        self.store.bind_role("root", "alice", "viewer", "*")
        self.store.authorize("alice", "telemetry.read", "org/acme")
        first = self.store.audit_events(limit=1, after_sequence=0)
        second = self.store.audit_events(
            limit=1, after_sequence=first[-1]["sequence"]
        )
        self.assertEqual(len(first), 1)
        self.assertEqual(len(second), 1)
        self.assertGreater(second[0]["sequence"], first[0]["sequence"])
        self.assertEqual([], self.store.audit_events(
            limit=10, after_sequence=second[-1]["sequence"]
        ))
        with self.assertRaises(ValueError):
            self.store.audit_events(after_sequence=-1)

    def test_restart(self):
        self.store.bind_role("root", "alice", "developer", "project/p1/*")
        reopened = AuthorizationStore(self.store.database)
        self.assertTrue(reopened.authorize("alice", "builds.run", "project/p1/build").allowed)
        self.assertTrue(reopened.verify_audit_chain())

    def test_api_tokens_are_hashed_expiring_and_revocable(self):
        issued = self.store.issue_token("root", "service/build-agent", "build agent", 60)
        self.assertEqual(
            self.store.authenticate_token(issued["token"]), "service/build-agent"
        )
        metadata = self.store.list_tokens("service/build-agent")
        self.assertEqual(metadata[0]["token_id"], issued["token_id"])
        self.assertNotIn(issued["token"], str(metadata))
        with self.store._connect() as db:
            stored = db.execute(
                "SELECT token_sha256 FROM api_tokens WHERE token_id=?",
                (issued["token_id"],),
            ).fetchone()["token_sha256"]
        self.assertNotEqual(stored, issued["token"])
        self.assertTrue(self.store.revoke_token("root", issued["token_id"]))
        self.assertIsNone(self.store.authenticate_token(issued["token"]))
        expiring = self.store.issue_token("root", "service/short-lived", expires_in_seconds=60)
        with self.store._connect() as db:
            db.execute(
                "UPDATE api_tokens SET expires_at=? WHERE token_id=?",
                (time.time() - 1, expiring["token_id"]),
            )
        self.assertIsNone(self.store.authenticate_token(expiring["token"]))
        with self.assertRaises(ValueError):
            self.store.issue_token("root", "service/bad", expires_in_seconds=30)

    def test_api_token_project_scopes_are_persisted_and_revocation_aware(self):
        issued=self.store.issue_token(
            "root","alice","deployment tool",3600,["project-a","project-b"]
        )
        self.assertEqual(self.store.token_scopes(issued["token"]),
                         ("project-a","project-b"))
        metadata=self.store.list_tokens("alice")
        self.assertEqual(metadata[0]["scopes"],["project-a","project-b"])
        self.assertTrue(self.store.revoke_own_token(
            "alice","alice",issued["token_id"]
        ))
        self.assertIsNone(self.store.token_scopes(issued["token"]))
        self.assertFalse(self.store.revoke_own_token(
            "bob","bob",issued["token_id"]
        ))

    def test_api_token_scope_validation_rejects_empty_or_duplicate_scopes(self):
        with self.assertRaisesRegex(ValueError,"scopes"):
            self.store.issue_token("root","alice",scopes=[])
        with self.assertRaisesRegex(ValueError,"scopes"):
            self.store.issue_token("root","alice",scopes=["project-a","project-a"])

    def test_self_rotation_revokes_old_token_and_keeps_scope(self):
        old=self.store.issue_token("alice","alice",scopes=["project-a"],expires_in_seconds=3600)
        replacement=self.store.rotate_own_token("alice","alice",old["token_id"],expires_in_seconds=7200)
        self.assertIsNone(self.store.authenticate_token(old["token"]))
        self.assertEqual(self.store.authenticate_token(replacement["token"]),"alice")
        self.assertEqual(self.store.token_scopes(replacement["token"]),("project-a",))
        self.assertIsNone(self.store.rotate_own_token("bob","bob",replacement["token_id"]))

    def test_concurrent_writers_preserve_a_single_audit_chain(self):
        second = AuthorizationStore(self.store.database)
        self.store.bind_role("root", "alice", "viewer", "*")
        stores = [self.store, second] * 12
        with ThreadPoolExecutor(max_workers=8) as pool:
            decisions = list(pool.map(
                lambda item: item.authorize("alice", "telemetry.read", "org/acme"),
                stores,
            ))
        self.assertTrue(all(item.allowed for item in decisions))
        self.assertEqual(25, len(self.store.audit_events(limit=100)))
        self.assertTrue(second.verify_audit_chain())


if __name__ == "__main__":
    unittest.main()
