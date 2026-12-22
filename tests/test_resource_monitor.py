import tempfile
from types import SimpleNamespace
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from control_plane.resource_monitor import HostResourceMonitor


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
                "control_plane.resource_monitor.os.getloadavg", return_value=(2.0, 1.5, 1.0)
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
            with patch("control_plane.resource_monitor.os.getloadavg", side_effect=OSError), patch(
                "control_plane.resource_monitor.shutil.disk_usage", side_effect=OSError
            ):
                sample = monitor.sample()
        self.assertIsNone(sample["cpu_load_1m"])
        self.assertIsNone(sample["memory_total_mb"])
        self.assertIsNone(sample["memory_available_mb"])
        self.assertIsNone(sample["disk_total_gb"])
        self.assertIsNone(sample["disk_available_gb"])

    def test_monitor_rejects_naive_clock(self):
        monitor = HostResourceMonitor(clock=lambda: datetime(2026, 12, 22))
        with self.assertRaisesRegex(ValueError, "timezone-aware"):
            monitor.sample()


if __name__ == "__main__":
    unittest.main()
