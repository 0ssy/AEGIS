import hashlib
import tempfile
import unittest
from pathlib import Path

from control_plane.artifact_registry import (
    ArtifactRegistryError, LocalArtifactRegistry,
)


ARTIFACT = "sha256:" + "a" * 64


class LocalArtifactRegistryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "registry"
        self.registry = LocalArtifactRegistry(str(self.root), max_artifact_bytes=1024)

    def tearDown(self):
        self.registry.close()
        self.temp.cleanup()

    def exporter(self, artifact_id, destination):
        payload = b"immutable OCI archive test"
        Path(destination).write_bytes(payload)
        return {
            "artifact_id": artifact_id,
            "archive_path": destination,
            "archive_sha256": hashlib.sha256(payload).hexdigest(),
            "size_bytes": len(payload),
        }

    def test_publish_is_durable_and_checksum_verified(self):
        record = self.registry.publish(ARTIFACT, self.exporter, metadata={"build_id":"build-1"})
        self.assertEqual(record.artifact_id, ARTIFACT)
        self.assertEqual(record.metadata["build_id"], "build-1")
        self.registry.close()
        self.registry = LocalArtifactRegistry(str(self.root), max_artifact_bytes=1024)
        loaded = self.registry.get(ARTIFACT)
        self.assertEqual(loaded.archive_sha256, record.archive_sha256)
        self.assertEqual(len(self.registry.list()), 1)

    def test_tampered_archive_is_rejected(self):
        record = self.registry.publish(ARTIFACT, self.exporter)
        archive = self.root / record.archive_name
        archive.write_bytes(b"tampered")
        with self.assertRaisesRegex(ArtifactRegistryError, "size changed|checksum mismatch"):
            self.registry.get(ARTIFACT)

    def test_invalid_image_id_and_oversized_archive_are_rejected(self):
        with self.assertRaises(ValueError):
            self.registry.publish("latest", self.exporter)
        def oversized(artifact_id, destination):
            payload = b"x" * 1025
            Path(destination).write_bytes(payload)
            return {
                "artifact_id": artifact_id, "archive_path": destination,
                "archive_sha256": hashlib.sha256(payload).hexdigest(),
                "size_bytes": len(payload),
            }
        with self.assertRaisesRegex(ArtifactRegistryError, "size"):
            self.registry.publish(ARTIFACT, oversized)

    def test_existing_artifact_is_idempotent(self):
        first = self.registry.publish(ARTIFACT, self.exporter)
        second = self.registry.publish(ARTIFACT, lambda *_: self.fail("must not re-export"))
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
