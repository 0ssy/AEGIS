import hashlib
import json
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

    def test_sbom_is_validated_immutable_durable_and_bound_to_artifact(self):
        self.registry.publish(ARTIFACT, self.exporter)
        document = {
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": [{"type": "library", "name": "sample", "version": "1.2"}],
        }
        first = self.registry.put_sbom(ARTIFACT, document)
        self.assertEqual(first["format"], "CycloneDX")
        self.assertEqual(self.registry.put_sbom(ARTIFACT, document), first)
        self.registry.close()
        self.registry = LocalArtifactRegistry(str(self.root), max_artifact_bytes=1024)
        self.assertEqual(self.registry.get_sbom(ARTIFACT), first)
        with self.assertRaisesRegex(ArtifactRegistryError, "integrity"):
            self.registry._db.execute("UPDATE artifact_sboms SET document_json='{}' WHERE artifact_id=?", (ARTIFACT,))
            self.registry.get_sbom(ARTIFACT)

    def test_sbom_rejects_invalid_documents_and_replacement(self):
        self.registry.publish(ARTIFACT, self.exporter)
        with self.assertRaisesRegex(ValueError, "supported CycloneDX or SPDX"):
            self.registry.put_sbom(ARTIFACT, {"components": []})
        document = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "sample", "dataLicense": "CC0-1.0", "packages": []}
        self.registry.put_sbom(ARTIFACT, document)
        with self.assertRaisesRegex(ArtifactRegistryError, "immutable"):
            self.registry.put_sbom(ARTIFACT, dict(document, name="changed"))

    def test_generated_sbom_inventories_supported_manifests_and_binds_digest(self):
        from control_plane.sbom import generate_sbom
        with tempfile.TemporaryDirectory() as context:
            (Path(context) / "requirements.txt").write_text("requests==2.32.0\nflask>=3\n", encoding="utf-8")
            (Path(context) / "package-lock.json").write_text(json.dumps({
                "lockfileVersion": 3,
                "packages": {"": {"name":"app"}, "node_modules/express": {"version":"4.19.0"}},
            }), encoding="utf-8")
            self.registry.publish(ARTIFACT, self.exporter)
            document = generate_sbom(context, artifact_id=ARTIFACT, build_id="build-sbom")
            self.assertEqual(document["bomFormat"], "CycloneDX")
            self.assertEqual(len(document["components"]), 3)
            self.assertIn("pkg:pypi/requests@2.32.0", {item["purl"] for item in document["components"]})
            self.assertIn("pkg:npm/express@4.19.0", {item["purl"] for item in document["components"]})
            attached = self.registry.put_sbom(ARTIFACT, document)
            self.assertEqual(attached["format"], "CycloneDX")
            mismatched = generate_sbom(context, artifact_id="sha256:" + "e" * 64, build_id="build-other")
            with self.assertRaisesRegex(ValueError, "binding"):
                self.registry.put_sbom(ARTIFACT, mismatched)
            spdx_id = "sha256:" + "e" * 64
            self.registry.publish(spdx_id, self.exporter)
            spdx = generate_sbom(context, artifact_id=spdx_id, build_id="build-spdx", format_name="SPDX")
            self.assertEqual(self.registry.put_sbom(spdx_id, spdx)["format"], "SPDX")

    def test_tags_are_project_scoped_immutable_and_protect_retention(self):
        first = "sha256:" + "1" * 64
        second = "sha256:" + "2" * 64
        self.registry.publish(first, self.exporter, metadata={"project_id":"project-a"})
        self.registry.publish(second, self.exporter, metadata={"project_id":"project-a"})
        self.registry.tag("project-a", "stable", first)
        self.assertEqual(self.registry.resolve_tag("project-a", "stable")["artifact_id"], first)
        with self.assertRaisesRegex(ArtifactRegistryError, "immutable"):
            self.registry.tag("project-a", "stable", second)
        with self.assertRaises(PermissionError):
            self.registry.tag("project-b", "stable", first)
        self.assertEqual(self.registry.prune(project_id="project-a", keep=0, older_than_seconds=0), (second,))
        self.assertEqual(self.registry.get(first).artifact_id, first)
        self.assertFalse(self.registry.delete_tag("project-a", "stable") is False)


if __name__ == "__main__":
    unittest.main()
