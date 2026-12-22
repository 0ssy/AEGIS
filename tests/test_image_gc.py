import json
import subprocess
import unittest
from datetime import datetime, timedelta, timezone

from control_plane.image_gc import ImageGarbageCollector, ManagedImage
from control_plane.node_agent import DockerCLIAdapter, RuntimeExecutionError


NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
IMAGE_A = "sha256:" + "a" * 64
IMAGE_B = "sha256:" + "b" * 64
IMAGE_C = "sha256:" + "c" * 64


class FakeImageRuntime:
    def __init__(self, images, in_use=()):
        self.images = tuple(images)
        self.in_use = frozenset(in_use)
        self.removed = []

    def list_managed_images(self):
        return self.images

    def list_container_image_ids(self):
        return self.in_use

    def remove_managed_image_tag(self, tag, *, expected_image_id):
        self.removed.append((tag, expected_image_id))


class TestImageGarbageCollector(unittest.TestCase):
    def test_removes_only_old_unreferenced_images_with_bounded_tag_count(self):
        runtime = FakeImageRuntime((
            ManagedImage(IMAGE_A, NOW - timedelta(days=60), ("aegis-build:old-a",)),
            ManagedImage(IMAGE_B, NOW - timedelta(days=60), ("aegis-build:old-b",)),
            ManagedImage(IMAGE_C, NOW - timedelta(days=60), ("aegis-build:old-c",)),
            ManagedImage("sha256:" + "d" * 64, NOW - timedelta(days=1), ("aegis-build:fresh",)),
        ), in_use=(IMAGE_B,))
        collector = ImageGarbageCollector(
            runtime,
            protected_image_ids=lambda: (IMAGE_A,),
            retention_seconds=30 * 24 * 60 * 60,
            max_tags_per_run=1,
            clock=lambda: NOW,
        )
        result = collector.run_once()
        self.assertEqual(result.scanned_images, 4)
        self.assertEqual(result.protected_images, 1)
        self.assertEqual(result.in_use_images, 1)
        self.assertEqual(result.eligible_tags, ("aegis-build:old-c",))
        self.assertEqual(result.removed_tags, ("aegis-build:old-c",))
        self.assertEqual(runtime.removed, [("aegis-build:old-c", IMAGE_C)])

    def test_dry_run_reports_candidates_without_mutating_runtime(self):
        runtime = FakeImageRuntime((
            ManagedImage(IMAGE_A, NOW - timedelta(days=60), ("aegis-build:old",)),
        ))
        collector = ImageGarbageCollector(
            runtime, protected_image_ids=lambda: (), clock=lambda: NOW
        )
        result = collector.run_once(dry_run=True)
        self.assertEqual(result.eligible_tags, ("aegis-build:old",))
        self.assertEqual(result.removed_tags, ())
        self.assertEqual(runtime.removed, [])

    def test_collector_rechecks_state_before_each_image_tag_removal(self):
        runtime = FakeImageRuntime((
            ManagedImage(IMAGE_A, NOW - timedelta(days=60), ("aegis-build:old",)),
        ))
        calls = {"count": 0}
        def protected():
            calls["count"] += 1
            return () if calls["count"] == 1 else (IMAGE_A,)
        collector = ImageGarbageCollector(
            runtime, protected_image_ids=protected, clock=lambda: NOW
        )
        result = collector.run_once()
        self.assertEqual(result.eligible_tags, ("aegis-build:old",))
        self.assertEqual(result.removed_tags, ())
        self.assertEqual(runtime.removed, [])

    def test_invalid_protected_identity_fails_closed(self):
        runtime = FakeImageRuntime((
            ManagedImage(IMAGE_A, NOW - timedelta(days=60), ("aegis-build:old",)),
        ))
        collector = ImageGarbageCollector(
            runtime, protected_image_ids=lambda: ("latest",), clock=lambda: NOW
        )
        with self.assertRaisesRegex(ValueError, "invalid immutable"):
            collector.run_once()


class TestDockerImageGarbageCollectionAdapter(unittest.TestCase):
    def test_adapter_lists_only_labelled_aegis_build_images_and_all_container_refs(self):
        image = {
            "Id": IMAGE_A,
            "Created": "2026-01-01T00:00:00Z",
            "RepoTags": ["aegis-build:build-1", "external:keep"],
            "Config": {"Labels": {
                "io.aegis.managed": "true",
                "io.aegis.build-id": "build-1",
            }},
        }
        container = {"Image": IMAGE_B}
        calls = []
        def runner(command, **kwargs):
            calls.append(command)
            if command[1:4] == ["image", "ls", "--no-trunc"]:
                return subprocess.CompletedProcess(command, 0, IMAGE_A + "\n", "")
            if command[1:3] == ["image", "inspect"]:
                return subprocess.CompletedProcess(command, 0, json.dumps([image]), "")
            if command[1:5] == ["container", "ls", "--all", "--quiet"]:
                return subprocess.CompletedProcess(command, 0, "container-1\n", "")
            if command[1:3] == ["container", "inspect"]:
                return subprocess.CompletedProcess(command, 0, json.dumps([container]), "")
            if command[1:3] == ["image", "rm"]:
                return subprocess.CompletedProcess(command, 0, "aegis-build:build-1\n", "")
            raise AssertionError(command)

        adapter = DockerCLIAdapter(executable="/usr/bin/docker", runner=runner)
        images = adapter.list_managed_images()
        self.assertEqual(len(images), 1)
        self.assertEqual(images[0].image_id, IMAGE_A)
        self.assertEqual(images[0].tags, ("aegis-build:build-1",))
        self.assertEqual(adapter.list_container_image_ids(), frozenset({IMAGE_B}))
        adapter.remove_managed_image_tag("aegis-build:build-1", expected_image_id=IMAGE_A)
        self.assertIn(["/usr/bin/docker", "image", "rm", "aegis-build:build-1"], calls)

    def test_adapter_refuses_tag_retargeted_to_a_different_image(self):
        calls = []
        def runner(command, **kwargs):
            calls.append(command)
            if command[1:3] == ["image", "inspect"]:
                return subprocess.CompletedProcess(command, 0, json.dumps([{
                    "Id": IMAGE_B,
                }]), "")
            return subprocess.CompletedProcess(command, 0, "", "")
        adapter = DockerCLIAdapter(executable="/usr/bin/docker", runner=runner)
        with self.assertRaisesRegex(RuntimeExecutionError, "changed after"):
            adapter.remove_managed_image_tag(
                "aegis-build:build-1", expected_image_id=IMAGE_A
            )
        self.assertFalse(any(command[1:3] == ["image", "rm"] for command in calls))

    def test_adapter_rejects_non_aegis_tag_removal(self):
        adapter = DockerCLIAdapter(
            executable="/usr/bin/docker",
            runner=lambda command, **kwargs: subprocess.CompletedProcess(command, 0, "", ""),
        )
        with self.assertRaisesRegex(ValueError, "only validated"):
            adapter.remove_managed_image_tag("external:tag", expected_image_id=IMAGE_A)


if __name__ == "__main__":
    unittest.main()
