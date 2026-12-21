import os
import tempfile
import unittest
from pathlib import Path
import subprocess

from control_plane.artifacts import (
    ArtifactError, ArtifactManifest, ArtifactNotFoundError,
    ArtifactStore, OCIImageExporter, OCIImageLoader,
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

    def test_loader_fetches_bundle_loads_image_and_removes_archive(self):
        class Client:
            def __init__(self): self.path=None
            def fetch(self,manifest,destination):
                self.path=Path(destination)/"remote.tar"
                self.path.write_bytes(b"downloaded-archive")
                return self.path
        client=Client()
        calls=[]
        def runner(command,**kwargs):
            calls.append(command)
            if command[1:3]==["image","inspect"] and len(calls)==1:
                return subprocess.CompletedProcess(command,1,stdout="",stderr="not found")
            return subprocess.CompletedProcess(command,0,stdout="loaded",stderr="")
        manifest=ArtifactManifest(
            artifact_id=IMAGE,bundle_digest="sha256:"+"b"*64,size_bytes=4096
        )
        loader=OCIImageLoader(
            client,executable="/usr/bin/docker",
            cache_dir=str(self.root/"node-cache"),runner=runner,
        )
        loader.ensure(manifest)
        self.assertEqual(calls[0][1:3],["image","inspect"])
        self.assertEqual(calls[1][1:3],["image","load"])
        self.assertEqual(calls[2][1:3],["image","inspect"])
        self.assertFalse(client.path.exists())

    def test_loader_skips_download_when_image_is_already_present(self):
        class Client:
            def fetch(self,*args):
                raise AssertionError("existing image must not be downloaded")
        calls=[]
        def runner(command,**kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command,0,stdout="present",stderr="")
        manifest=ArtifactManifest(
            artifact_id=IMAGE,bundle_digest="sha256:"+"b"*64,size_bytes=4096
        )
        loader=OCIImageLoader(
            Client(),executable="/usr/bin/docker",
            cache_dir=str(self.root/"node-cache"),runner=runner,
        )
        loader.ensure(manifest)
        self.assertEqual(len(calls),1)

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
