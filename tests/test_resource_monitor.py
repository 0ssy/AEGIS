import tempfile
from types import SimpleNamespace
from unittest.mock import Mock
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from control_plane.resource_monitor import HostResourceMonitor, collect_resource_usage


class HostResourceMonitorTests(unittest.TestCase):
    def test_collects_load_memory_disk_and_timestamp(self):
        with tempfile.TemporaryDirectory() as root:
            meminfo = Path(root) / "meminfo"
            meminfo.write_text(
                "MemTotal:       16384000 kB\n"
                "MemAvailable:    8192000 kB\n"
                "MemFree:         4096000 kB\n",
                encoding="ascii",
            )
            monitor = HostResourceMonitor(
                disk_path=root,
                meminfo_path=str(meminfo),
                clock=lambda: datetime(2026, 12, 22, 8, 0, tzinfo=timezone.utc),
            )
            with patch("control_plane.resource_monitor.os.cpu_count", return_value=8), patch(
                "control_plane.resource_monitor.os.getloadavg", create=True, return_value=(2.0, 1.5, 1.0)
            ), patch(
                "control_plane.resource_monitor.shutil.disk_usage",
                return_value=SimpleNamespace(total=100 * 1024**3, used=60 * 1024**3, free=40 * 1024**3),
            ):
                sample = monitor.sample()
        self.assertEqual(sample["cpu_count"], 8)
        self.assertEqual(sample["cpu_load_1m"], 2.0)
        self.assertEqual(sample["memory_total_mb"], 16000)
        self.assertEqual(sample["memory_available_mb"], 8000)
        self.assertEqual(sample["disk_total_gb"], 100.0)
        self.assertEqual(sample["disk_available_gb"], 40.0)
        self.assertEqual(sample["observed_at"], "2026-12-22T08:00:00+00:00")

    def test_unsupported_host_metrics_are_reported_as_unavailable(self):
        with tempfile.TemporaryDirectory() as root:
            monitor = HostResourceMonitor(
                disk_path=root,
                meminfo_path=str(Path(root) / "missing"),
            )
            with patch("control_plane.resource_monitor.os.getloadavg", create=True, side_effect=OSError), patch(
                "control_plane.resource_monitor.shutil.disk_usage", side_effect=OSError
            ):
                sample = monitor.sample()
        self.assertIsNone(sample["cpu_load_1m"])
        self.assertIsNone(sample["memory_total_mb"])
        self.assertIsNone(sample["memory_available_mb"])
        self.assertIsNone(sample["disk_total_gb"])
        self.assertIsNone(sample["disk_available_gb"])

    def test_collects_optional_container_counters_without_losing_host_sample(self):
        class Runtime:
            def resource_usage(self):
                return [{"workload_id": "web", "cpu_percent": 4.0}]
        monitor = Mock()
        monitor.sample.return_value = {"cpu_count": 4, "memory_available_mb": 1024}
        sample = collect_resource_usage(monitor, Runtime())
        self.assertEqual(sample["cpu_count"], 4)
        self.assertEqual(sample["workloads"], [{"workload_id": "web", "cpu_percent": 4.0}])

    def test_container_sampling_failure_preserves_host_sample_and_reports_error(self):
        class Runtime:
            def resource_usage(self):
                raise RuntimeError("docker daemon unavailable")
        monitor = Mock()
        monitor.sample.return_value = {"cpu_count": 4}
        errors = []
        sample = collect_resource_usage(
            monitor, Runtime(), on_error=lambda component, exc: errors.append((component, str(exc)))
        )
        self.assertEqual(sample["cpu_count"], 4)
        self.assertIsNone(sample["workloads"])
        self.assertEqual(errors, [("container-resource-usage", "docker daemon unavailable")])

    def test_uses_actual_docker_storage_root_for_disk_admission(self):
        class Runtime:
            def storage_root(self):
                return "/var/lib/docker"
            def resource_usage(self):
                return []
        monitor = Mock()
        monitor.sample.return_value = {
            "cpu_count": 4, "disk_total_gb": 10.0, "disk_available_gb": 8.0
        }
        with patch(
            "control_plane.resource_monitor.shutil.disk_usage",
            return_value=SimpleNamespace(total=200 * 1024**3, free=50 * 1024**3),
        ) as disk_usage_mock:
            sample = collect_resource_usage(monitor, Runtime())
        disk_usage_mock.assert_called_once_with("/var/lib/docker")
        self.assertEqual(sample["disk_total_gb"], 200.0)
        self.assertEqual(sample["disk_available_gb"], 50.0)
        self.assertEqual(sample["workloads"], [])

    def test_unknown_docker_storage_capacity_fails_closed(self):
        class Runtime:
            def storage_root(self):
                raise RuntimeError("docker info unavailable")
            def resource_usage(self):
                return []
        monitor = Mock()
        monitor.sample.return_value = {
            "cpu_count": 4, "disk_total_gb": 10.0, "disk_available_gb": 8.0
        }
        errors = []
        sample = collect_resource_usage(
            monitor, Runtime(),
            on_error=lambda component, exc: errors.append((component, str(exc))),
        )
        self.assertIsNone(sample["disk_total_gb"])
        self.assertEqual(sample["disk_available_gb"], 0.0)
        self.assertEqual(errors, [("container-storage-capacity", "docker info unavailable")])

    def test_monitor_rejects_naive_clock(self):
        monitor = HostResourceMonitor(clock=lambda: datetime(2026, 12, 22))
        with self.assertRaisesRegex(ValueError, "timezone-aware"):
            monitor.sample()


if __name__ == "__main__":
    unittest.main()
