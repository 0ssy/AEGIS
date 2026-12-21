import os
import tempfile
import unittest
from pathlib import Path
import subprocess

from control_plane.artifacts import (
    ArtifactError, ArtifactManifest, ArtifactNotFoundError,
    ArtifactStore, OCIImageExporter,
)

IMAGE="sha256:"+"a"*64


class TestArtifactStore(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.store=ArtifactStore(str(self.root/"store"),max_bundle_bytes=1024*1024)

    def tearDown(self):
        self.temp.cleanup()

    def test_content_addressed_store_returns_manifest_and_verified_bundle(self):
        source=self.root/"image.tar"
        source.write_bytes(b"oci-image-archive-data")
        manifest=self.store.put_bundle(IMAGE,str(source))
        self.assertEqual(manifest.artifact_id,IMAGE)
        path,size=self.store.get_bundle(manifest.bundle_digest)
        self.assertEqual(path.read_bytes(),source.read_bytes())
        self.assertEqual(size,len(source.read_bytes()))

    def test_store_rejects_symlinks_empty_files_and_oversized_bundles(self):
        source=self.root/"source.tar"
        source.write_bytes(b"data")
        link=self.root/"link.tar"
        link.symlink_to(source)
        with self.assertRaisesRegex(ValueError,"regular non-symlink"):
            self.store.put_bundle(IMAGE,str(link))
        empty=self.root/"empty.tar"
        empty.touch()
        with self.assertRaisesRegex(ValueError,"empty"):
            self.store.put_bundle(IMAGE,str(empty))
        large=self.root/"large.tar"
        large.write_bytes(b"x"*(1024*1024+1))
        with self.assertRaisesRegex(ValueError,"size limit"):
            self.store.put_bundle(IMAGE,str(large))

    def test_store_detects_tampering_and_supports_delete(self):
        source=self.root/"image.tar"
        source.write_bytes(b"archive")
        manifest=self.store.put_bundle(IMAGE,str(source))
        path,_=self.store.get_bundle(manifest.bundle_digest)
        path.write_bytes(b"tampered")
        with self.assertRaisesRegex(ArtifactError,"integrity"):
            self.store.get_bundle(manifest.bundle_digest)
        self.assertTrue(self.store.delete(manifest.bundle_digest))
        with self.assertRaises(ArtifactNotFoundError):
            self.store.get_bundle(manifest.bundle_digest)
        self.assertFalse(self.store.delete(manifest.bundle_digest))

    def test_manifest_rejects_image_or_bundle_identity_mismatch(self):
        with self.assertRaises(ValueError):
            ArtifactManifest(
                artifact_id="latest",bundle_digest="sha256:"+"b"*64,size_bytes=10
            )
        with self.assertRaises(ValueError):
            ArtifactManifest(
                artifact_id=IMAGE,bundle_digest="sha256:"+"b"*64,size_bytes=0
            )

    def test_exporter_uses_docker_image_save_and_stores_result(self):
        calls=[]
        def runner(command,**kwargs):
            calls.append(command)
            output=command[command.index("--output")+1]
            Path(output).write_bytes(b"saved-oci-image")
            return subprocess.CompletedProcess(command,0,stdout="",stderr="")
        exporter=OCIImageExporter(
            self.store,executable="/usr/bin/docker",runner=runner
        )
        manifest=exporter.export(IMAGE)
        self.assertEqual(calls[0][1:4],["image","save","--output"])
        path,size=self.store.get_bundle(manifest.bundle_digest)
        self.assertEqual(path.read_bytes(),b"saved-oci-image")
        self.assertEqual(size,len(b"saved-oci-image"))


if __name__ == "__main__":
    unittest.main()
