import json
import shutil
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from pathlib import Path

from control_plane.http_api import AegisHTTPAPI
from control_plane.state_store import SQLiteStateRepository
from control_plane.storage import LocalFilesystemVolumeProvider


TOKEN = "storage-api-test-" + "x" * 40


class FakeDeploymentService:
    def deploy(self, request):
        raise AssertionError("deployment route is not used by storage tests")


class TestAegisStorageHTTPAPI(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.repository = SQLiteStateRepository()
        self.provider = LocalFilesystemVolumeProvider(
            root_dir=str(Path(self.temp.name) / "node-storage"),
            node_id="node-a",
        )
        self.api = AegisHTTPAPI(
            repository=self.repository,
            deployment_service=FakeDeploymentService(),
            bearer_token=TOKEN,
            volume_provider=self.provider,
            port=0,
        )
        self.thread = threading.Thread(target=self.api.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://%s:%s" % self.api.address

    def tearDown(self):
        self.api.shutdown()
        self.api.server_close()
        self.thread.join(timeout=3)
        self.provider.close()
        self.repository.close()
        self.temp.cleanup()

    def request(self, path, *, method="GET", body=None, token=TOKEN):
        headers = {}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urlopen(req, timeout=3) as response:
                return response.status, json.loads(response.read())
        except HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_volume_create_list_get_and_delete_api(self):
        status, body = self.request(
            "/v1/volumes",
            method="POST",
            body={"scope": "project-a", "volume_id": "db-data", "capacity_bytes": 1024 * 1024},
        )
        self.assertEqual(status, 201)
        self.assertEqual(body["volume"]["node_id"], "node-a")
        self.assertNotIn("path", body["volume"])
        status, body = self.request("/v1/volumes?scope=project-a")
        self.assertEqual(status, 200)
        self.assertEqual([item["volume_id"] for item in body["volumes"]], ["db-data"])
        status, body = self.request("/v1/volumes/db-data?scope=project-a")
        self.assertEqual(status, 200)
        self.assertEqual(body["volume"]["capacity_bytes"], 1024 * 1024)
        status, body = self.request("/v1/volumes/db-data?scope=project-a", method="DELETE")
        self.assertEqual(status, 200)
        self.assertTrue(body["deleted"])

    def test_inode_quota_requires_kernel_enforcing_backend(self):
        status, body = self.request(
            "/v1/volumes",
            method="POST",
            body={
                "scope": "project-a", "volume_id": "inode-limited",
                "capacity_bytes": 8192, "inode_limit": 512,
            },
        )
        self.assertEqual(status, 400)
        self.assertIn("quota backend", body["error"].lower())
        self.assertEqual(self.provider.list_volumes("project-a"), [])

    def test_snapshot_backup_import_and_restore_workflows(self):
        status, created = self.request(
            "/v1/volumes",
            method="POST",
            body={"scope": "project-a", "volume_id": "db-data", "capacity_bytes": 1024 * 1024},
        )
        self.assertEqual(status, 201)
        volume = self.provider.get_volume("project-a", "db-data")
        (Path(volume.path) / "records.txt").write_text("database-records", encoding="utf-8")

        self.provider.attach("project-a", "db-data", "database", generation=3)
        status, body = self.request(
            "/v1/volumes/db-data/snapshots",
            method="POST",
            body={"scope": "project-a", "snapshot_id": "snapshot-1"},
        )
        self.assertEqual(status, 409)
        self.provider.detach("project-a", "db-data", "database", generation=3)

        status, body = self.request(
            "/v1/volumes/db-data/snapshots",
            method="POST",
            body={"scope": "project-a", "snapshot_id": "snapshot-1"},
        )
        self.assertEqual(status, 201)
        snapshot = body["snapshot"]
        self.assertNotIn("archive_path", snapshot)
        status, body = self.request("/v1/snapshots?scope=project-a&volume_id=db-data")
        self.assertEqual(status, 200)
        self.assertEqual(body["snapshots"][0]["snapshot_id"], "snapshot-1")

        status, body = self.request(
            "/v1/snapshots/snapshot-1/backups", method="POST", body={"backup_id": "backup-1"}
        )
        self.assertEqual(status, 201)
        backup = body["backup"]
        self.assertNotIn("archive_path", backup)
        copied = self.provider.imports_dir / "backup-copy.tar"
        shutil.copyfile(self.provider.get_backup("backup-1").archive_path, copied)
        status, body = self.request(
            "/v1/backups/import",
            method="POST",
            body={
                "scope": "project-a",
                "filename": copied.name,
                "backup_id": "backup-imported",
                "sha256": backup["sha256"],
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(body["backup"]["sha256"], backup["sha256"])

        status, body = self.request(
            "/v1/snapshots/snapshot-1/restore",
            method="POST",
            body={"new_volume_id": "restored-from-snapshot"},
        )
        self.assertEqual(status, 201)
        restored_snapshot = self.provider.get_volume("project-a", "restored-from-snapshot")
        self.assertEqual(
            (Path(restored_snapshot.path) / "records.txt").read_text(encoding="utf-8"),
            "database-records",
        )

        status, body = self.request(
            "/v1/backups/backup-imported/restore",
            method="POST",
            body={"new_volume_id": "restored-from-backup"},
        )
        self.assertEqual(status, 201)
        restored_backup = self.provider.get_volume("project-a", "restored-from-backup")
        self.assertEqual(
            (Path(restored_backup.path) / "records.txt").read_text(encoding="utf-8"),
            "database-records",
        )

    def test_storage_api_requires_authentication(self):
        status, body = self.request("/v1/volumes?scope=project-a", token=None)
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "unauthorized")

    def test_storage_api_reports_missing_provider(self):
        api = AegisHTTPAPI(
            repository=self.repository,
            deployment_service=FakeDeploymentService(),
            bearer_token=TOKEN,
            port=0,
        )
        thread = threading.Thread(target=api.serve_forever, daemon=True)
        thread.start()
        base = "http://%s:%s" % api.address
        req = Request(
            base + "/v1/volumes?scope=project-a",
            headers={"Authorization": "Bearer " + TOKEN},
        )
        try:
            with urlopen(req, timeout=3) as response:
                self.fail("storage API should be unavailable without a provider")
        except HTTPError as exc:
            self.assertEqual(exc.code, 503)
        finally:
            api.shutdown()
            api.server_close()
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
