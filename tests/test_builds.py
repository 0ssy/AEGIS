import sqlite3
import hashlib
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from control_plane.builds import (
    BuildConflictError, BuildExecutionError, BuildRepository, BuildRequest,
    BuildService, BuildStatus, LocalOCIBuilder,
)

NOW = datetime(2026, 12, 21, 20, 0, tzinfo=timezone.utc)
IMAGE_ID = "sha256:" + "a" * 64


class FakeRunner:
    def __init__(self, *, returncode=0, image_id=IMAGE_ID, stderr=""):
        self.returncode = returncode
        self.image_id = image_id
        self.stderr = stderr
        self.calls = []

    def __call__(self, command, **kwargs):
        self.calls.append((command, kwargs))
        if self.returncode == 0:
            if len(command) > 1 and command[1] == "save":
                archive = Path(command[command.index("--output") + 1])
                archive.write_bytes(b"fake-oci-archive")
            else:
                iidfile = Path(command[command.index("--iidfile") + 1])
                iidfile.write_text(self.image_id, encoding="utf-8")
        return subprocess.CompletedProcess(
            command, self.returncode, stdout="build output", stderr=self.stderr
        )


class TestLocalBuildPipeline(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.context = self.root / "app"
        self.context.mkdir()
        (self.context / "Dockerfile").write_text(
            "FROM scratch\n", encoding="utf-8"
        )
        self.repository = BuildRepository()
        self.runner = FakeRunner()
        self.builder = LocalOCIBuilder(
            allowed_roots=(str(self.root),),
            executable="/usr/bin/docker",
            runner=self.runner,
        )
        self.service = BuildService(
            self.repository, self.builder, clock=lambda: NOW
        )

    def tearDown(self):
        self.repository.close()
        self.temp.cleanup()

    def request(self, **overrides):
        values = {
            "scope": "project-a",
            "context_path": str(self.context),
            "dockerfile": "Dockerfile",
            "build_id": "build-001",
        }
        values.update(overrides)
        return BuildRequest(**values)

    def test_local_build_returns_immutable_artifact_and_persists_success(self):
        record = self.service.build(self.request())
        self.assertEqual(record.status, BuildStatus.SUCCEEDED)
        self.assertEqual(record.artifact_id, IMAGE_ID)
        self.assertIsNotNone(record.started_at)
        self.assertIsNotNone(record.completed_at)
        command, kwargs = self.runner.calls[0]
        self.assertIn("--network=none", command)
        self.assertIn("--pull=false", command)
        self.assertIn("--label", command)
        self.assertIn("io.aegis.managed=true", command)
        self.assertIn("io.aegis.build-id=build-001", command)
        self.assertIn("--iidfile", command)
        self.assertEqual(
            os.path.normcase(command[command.index("--file") + 1]),
            os.path.normcase(str(self.context / "Dockerfile")),
        )
        self.assertIn(os.path.normcase(str(self.context)), [os.path.normcase(item) for item in command])
        self.assertTrue(kwargs["capture_output"])
        self.assertTrue(kwargs["text"])
        self.assertNotIn("shell", kwargs)
        self.assertEqual(self.repository.get("build-001"), record)

    def test_build_failure_persists_safe_error_without_raw_builder_output(self):
        self.runner.returncode = 17
        self.runner.stderr = "password=super-secret"
        record = self.service.build(self.request())
        self.assertEqual(record.status, BuildStatus.FAILED)
        self.assertIn("exit code 17", record.error)
        self.assertNotIn("super-secret", record.error)
        self.assertIsNone(record.artifact_id)

    def test_build_context_outside_allowed_roots_is_rejected_before_execution(self):
        outside = Path(self.temp.name).parent
        record = self.service.build(self.request(context_path=str(outside)))
        self.assertEqual(record.status, BuildStatus.FAILED)
        self.assertIn("outside configured allowed roots", record.error)
        self.assertEqual(self.runner.calls, [])

    def test_windows_absolute_and_backslash_dockerfile_paths_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "safe path"):
            self.request(dockerfile=r"..\\outside\\Dockerfile")
        with self.assertRaisesRegex(ValueError, "safe path"):
            self.request(dockerfile=r"C:\\outside\\Dockerfile")

    def test_non_finite_builder_timeout_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "finite and positive"):
            LocalOCIBuilder(
                allowed_roots=(str(self.root),),
                executable="/usr/bin/docker",
                timeout_seconds=float("inf"),
                runner=self.runner,
            )

    def test_dockerfile_path_traversal_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "safe path"):
            self.request(dockerfile="../Dockerfile")

    def test_dockerfile_symlink_is_rejected(self):
        external = self.root / "external.Dockerfile"
        external.write_text("FROM scratch\n", encoding="utf-8")
        link = self.context / "LinkedDockerfile"
        try:
            link.symlink_to(external)
        except (OSError, NotImplementedError):
            self.skipTest("filesystem does not permit symlink creation")
        record = self.service.build(self.request(
            build_id="build-link", dockerfile="LinkedDockerfile"
        ))
        self.assertEqual(record.status, BuildStatus.FAILED)
        self.assertIn("symlinks are not allowed", record.error)
        self.assertEqual(self.runner.calls, [])

    def test_builder_timeout_is_persisted_as_failure(self):
        def timeout_runner(command, **kwargs):
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
        builder = LocalOCIBuilder(
            allowed_roots=(str(self.root),),
            executable="/usr/bin/docker",
            timeout_seconds=1,
            runner=timeout_runner,
        )
        service = BuildService(self.repository, builder, clock=lambda: NOW)
        record = service.build(self.request(build_id="build-timeout"))
        self.assertEqual(record.status, BuildStatus.FAILED)
        self.assertIn("exceeded its timeout", record.error)

    def test_invalid_image_id_is_not_registered_as_success(self):
        self.runner.image_id = "latest"
        record = self.service.build(self.request())
        self.assertEqual(record.status, BuildStatus.FAILED)
        self.assertIn("invalid immutable image ID", record.error)
        self.assertIsNone(record.artifact_id)

    def test_service_rejects_invalid_artifact_from_injected_builder(self):
        class InvalidBuilder:
            timeout_seconds = 1
            def build(self, request):
                return "latest"
        service = BuildService(
            self.repository, InvalidBuilder(), clock=lambda: NOW,
            lease_seconds=2,
        )
        record = service.build(self.request())
        self.assertEqual(record.status, BuildStatus.FAILED)
        self.assertIn("invalid immutable image ID", record.error)
        self.assertIsNone(record.artifact_id)

    def test_build_id_cannot_be_reused_for_different_inputs(self):
        self.service.build(self.request())
        with self.assertRaises(BuildConflictError):
            self.repository.create(
                self.request(dockerfile="Otherfile"),
                now=NOW,
            )

    def test_build_claim_is_exclusive_and_records_attempt_and_lease(self):
        self.repository.create(self.request(), now=NOW)
        first = self.repository.claim_pending(
            "worker-a", now=NOW, lease_seconds=30, limit=1
        )
        second = self.repository.claim_pending(
            "worker-b", now=NOW + timedelta(seconds=1), lease_seconds=30, limit=1
        )
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0].attempts, 1)
        self.assertEqual(first[0].lease_owner, "worker-a")
        self.assertEqual(second, ())

    def test_build_claim_is_exclusive_across_repository_connections(self):
        path = str(self.root / "shared-builds.sqlite")
        first_repository = BuildRepository(path)
        second_repository = BuildRepository(path)
        try:
            first_repository.create(self.request(), now=NOW)
            first_claim = first_repository.claim_pending(
                "worker-a", now=NOW, lease_seconds=30, limit=1
            )
            second_claim = second_repository.claim_pending(
                "worker-b", now=NOW + timedelta(seconds=1),
                lease_seconds=30, limit=1,
            )
            self.assertEqual(len(first_claim),1)
            self.assertEqual(second_claim,())
            self.assertEqual(second_repository.get("build-001").lease_owner,"worker-a")
        finally:
            first_repository.close()
            second_repository.close()

    def test_expired_build_lease_can_be_reclaimed_and_fences_old_worker(self):
        self.repository.create(self.request(), now=NOW)
        first = self.repository.claim_pending(
            "worker-a", now=NOW, lease_seconds=5, limit=1
        )[0]
        second = self.repository.claim_pending(
            "worker-b", now=NOW + timedelta(seconds=6), lease_seconds=30, limit=1
        )[0]
        self.assertEqual(second.attempts, 2)
        self.assertEqual(second.lease_owner, "worker-b")
        with self.assertRaises(BuildConflictError):
            self.repository.mark_succeeded(
                first.build_id, IMAGE_ID, worker_id="worker-a",
                now=NOW + timedelta(seconds=7),
            )
        completed = self.repository.mark_succeeded(
            second.build_id, IMAGE_ID, worker_id="worker-b",
            now=NOW + timedelta(seconds=7),
        )
        self.assertEqual(completed.status, BuildStatus.SUCCEEDED)
        self.assertIsNone(completed.lease_owner)
        self.assertIsNone(completed.lease_expires_at)

    def test_expired_build_lease_cannot_be_completed_by_stale_worker(self):
        self.repository.create(self.request(), now=NOW)
        self.repository.claim_pending(
            "worker-a", now=NOW, lease_seconds=5, limit=1
        )
        with self.assertRaises(BuildConflictError):
            self.repository.mark_succeeded(
                "build-001", IMAGE_ID, worker_id="worker-a",
                now=NOW + timedelta(seconds=6),
            )

    def test_expired_build_fails_after_maximum_attempts(self):
        self.repository.create(self.request(), now=NOW)
        self.repository.claim_pending(
            "worker-a", now=NOW, lease_seconds=5, limit=1, max_attempts=1
        )
        claims = self.repository.claim_pending(
            "worker-b", now=NOW + timedelta(seconds=6),
            lease_seconds=30, limit=1, max_attempts=1,
        )
        self.assertEqual(claims, ())
        record = self.repository.get("build-001")
        self.assertEqual(record.status, BuildStatus.FAILED)
        self.assertEqual(record.attempts, 1)
        self.assertIn("maximum attempts exhausted", record.error)

    def test_schema_migration_recovers_legacy_running_build_without_lease(self):
        path = self.root / "legacy-builds.sqlite"
        connection = sqlite3.connect(path)
        connection.execute("""
            CREATE TABLE builds (
                build_id TEXT PRIMARY KEY, scope TEXT NOT NULL,
                context_path TEXT NOT NULL, dockerfile TEXT NOT NULL,
                status TEXT NOT NULL, artifact_id TEXT, error TEXT,
                created_at TEXT NOT NULL, started_at TEXT,
                completed_at TEXT, fingerprint TEXT NOT NULL
            )
        """)
        connection.execute(
            """INSERT INTO builds(
                build_id,scope,context_path,dockerfile,status,created_at,
                started_at,fingerprint
            ) VALUES(?,?,?,?,?,?,?,?)""",
            (
                "legacy-build","project-a",str(self.context),"Dockerfile",
                "RUNNING",NOW.isoformat(),NOW.isoformat(),"f"*64,
            ),
        )
        connection.commit()
        connection.close()
        migrated = BuildRepository(str(path))
        try:
            claims = migrated.claim_pending(
                "migration-worker",now=NOW,lease_seconds=30,limit=1
            )
            self.assertEqual(len(claims),1)
            self.assertEqual(claims[0].build_id,"legacy-build")
            self.assertEqual(claims[0].attempts,1)
            self.assertEqual(claims[0].lease_owner,"migration-worker")
        finally:
            migrated.close()

    def test_service_recovers_a_build_after_worker_crash_and_lease_expiry(self):
        self.repository.create(self.request(), now=NOW)
        self.repository.claim_pending(
            "worker-that-crashed", now=NOW, lease_seconds=5, limit=1
        )
        service = BuildService(
            self.repository, self.builder,
            clock=lambda: NOW + timedelta(seconds=6),
            lease_seconds=960,
        )
        recovered = service.recover_pending("recovery-worker", limit=1)
        self.assertEqual(len(recovered), 1)
        self.assertEqual(recovered[0].status, BuildStatus.SUCCEEDED)
        self.assertEqual(recovered[0].attempts, 2)
        self.assertEqual(recovered[0].artifact_id, IMAGE_ID)

    def test_expired_recovery_worker_never_claims_new_queued_builds(self):
        self.repository.create(self.request(), now=NOW)
        service = BuildService(
            self.repository, self.builder,
            clock=lambda: NOW + timedelta(seconds=10),
            lease_seconds=960,
        )
        recovered = service.recover_expired("recovery-worker", limit=1)
        self.assertEqual(recovered, ())
        self.assertEqual(self.repository.get("build-001").status, BuildStatus.QUEUED)
        self.assertEqual(self.runner.calls, [])

    def test_expired_recovery_worker_recovers_only_stale_running_builds(self):
        self.repository.create(self.request(), now=NOW)
        self.repository.claim_pending(
            "crashed-worker", now=NOW, lease_seconds=5, limit=1
        )
        self.repository.create(
            self.request(build_id="still-queued"), now=NOW
        )
        service = BuildService(
            self.repository, self.builder,
            clock=lambda: NOW + timedelta(seconds=6),
            lease_seconds=960,
        )
        recovered = service.recover_expired("recovery-worker", limit=2)
        self.assertEqual([item.build_id for item in recovered], ["build-001"])
        self.assertEqual(recovered[0].status, BuildStatus.SUCCEEDED)
        self.assertEqual(
            self.repository.get("still-queued").status, BuildStatus.QUEUED
        )

    def test_recovery_claims_sequentially_so_later_builds_do_not_lose_lease(self):
        class MutableClock:
            def __init__(self):
                self.value = NOW
            def __call__(self):
                return self.value
            def advance(self, seconds):
                self.value += timedelta(seconds=seconds)
        clock = MutableClock()
        class SlowBuilder:
            timeout_seconds = 1
            def build(self, request):
                clock.advance(1.5)
                return IMAGE_ID
        self.repository.create(self.request(build_id="build-first"), now=NOW)
        self.repository.create(self.request(build_id="build-second"), now=NOW)
        service = BuildService(
            self.repository, SlowBuilder(), clock=clock, lease_seconds=2
        )
        results = service.recover_pending("worker-sequential", limit=2)
        self.assertEqual(len(results), 2)
        self.assertTrue(all(item.status == BuildStatus.SUCCEEDED for item in results))
        self.assertEqual([item.attempts for item in results], [1, 1])

    def test_file_backed_build_history_survives_repository_restart(self):
        path = str(self.root / "builds.sqlite")
        repository = BuildRepository(path)
        builder = LocalOCIBuilder(
            allowed_roots=(str(self.root),),
            executable="/usr/bin/docker",
            runner=FakeRunner(),
        )
        record = BuildService(repository, builder, clock=lambda: NOW).build(
            self.request(build_id="build-persistent")
        )
        repository.close()
        reopened = BuildRepository(path)
        try:
            restored = reopened.get("build-persistent")
            self.assertEqual(restored.status, BuildStatus.SUCCEEDED)
            self.assertEqual(restored.artifact_id, record.artifact_id)
        finally:
            reopened.close()


    def test_export_creates_hashed_archive_for_immutable_image(self):
        destination = self.root / "artifact.tar"
        archive = self.builder.export_artifact(IMAGE_ID, str(destination))
        self.assertEqual(archive["artifact_id"], IMAGE_ID)
        self.assertEqual(os.path.normcase(archive["archive_path"]), os.path.normcase(str(destination)))
        self.assertEqual(archive["size_bytes"], len(b"fake-oci-archive"))
        self.assertEqual(
            archive["archive_sha256"],
            hashlib.sha256(b"fake-oci-archive").hexdigest(),
        )
        command, kwargs = self.runner.calls[-1]
        self.assertEqual(command[1:3], ["save", "--output"])
        self.assertEqual(os.path.normcase(command[3]), os.path.normcase(str(destination)))
        self.assertTrue(kwargs["capture_output"])
        self.assertNotIn("shell", kwargs)

    def test_export_rejects_mutable_or_invalid_image_reference(self):
        with self.assertRaisesRegex(BuildExecutionError, "immutable"):
            self.builder.export_artifact("latest", str(self.root / "bad.tar"))
        self.assertEqual(self.runner.calls, [])

    def test_export_refuses_existing_destination(self):
        destination = self.root / "existing.tar"
        destination.write_bytes(b"do-not-overwrite")
        with self.assertRaisesRegex(BuildExecutionError, "must not already exist"):
            self.builder.export_artifact(IMAGE_ID, str(destination))
        self.assertEqual(self.runner.calls, [])


if __name__ == "__main__":
    unittest.main()
