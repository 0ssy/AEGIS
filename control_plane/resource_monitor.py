"""Host resource telemetry for local and remote AEGIS node agents."""
from __future__ import annotations

from datetime import datetime, timezone
import os
import shutil
from typing import Callable, Optional


class HostResourceMonitor:
    """Collect bounded, dependency-free host capacity observations.

    Linux load averages and /proc/meminfo are preferred. Unsupported platforms
    report unavailable measurements as None instead of inventing zero usage.
    Disk measurements are taken from the configured path, which should reside
    on the filesystem used for node data or container storage.
    """

    def __init__(
        self,
        *,
        disk_path: str = "/",
        meminfo_path: str = "/proc/meminfo",
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ):
        if not isinstance(disk_path, str) or not disk_path.strip():
            raise ValueError("disk_path must be a non-empty path")
        if not isinstance(meminfo_path, str) or not meminfo_path.strip():
            raise ValueError("meminfo_path must be a non-empty path")
        if not callable(clock):
            raise ValueError("clock must be callable")
        self.disk_path = disk_path
        self.meminfo_path = meminfo_path
        self.clock = clock

    def _memory(self) -> tuple[Optional[int], Optional[int]]:
        values = {}
        try:
            with open(self.meminfo_path, "r", encoding="ascii") as stream:
                for line in stream:
                    key, separator, raw = line.partition(":")
                    if not separator:
                        continue
                    parts = raw.strip().split()
                    if parts and parts[0].isdigit():
                        values[key] = int(parts[0])
        except (OSError, UnicodeError):
            return None, None
        total_kb = values.get("MemTotal")
        available_kb = values.get("MemAvailable")
        if available_kb is None:
            available_kb = sum(
                values.get(key, 0) for key in ("MemFree", "Buffers", "Cached")
            )
        if total_kb is None:
            return None, None
        available_kb = min(total_kb, max(0, available_kb))
        return total_kb // 1024, available_kb // 1024

    def sample(self) -> dict[str, object]:
        cpu_count = os.cpu_count() or 1
        getloadavg = getattr(os, "getloadavg", None)
        try:
            load_1m = float(getloadavg()[0]) if callable(getloadavg) else None
            if load_1m is not None and load_1m < 0:
                load_1m = None
        except (OSError, TypeError, ValueError, IndexError):
            load_1m = None
        memory_total_mb, memory_available_mb = self._memory()
        try:
            disk = shutil.disk_usage(self.disk_path)
            disk_total_gb = round(disk.total / (1024 ** 3), 3)
            disk_available_gb = round(disk.free / (1024 ** 3), 3)
        except OSError:
            disk_total_gb = None
            disk_available_gb = None
        observed_at = self.clock()
        if observed_at.tzinfo is None:
            raise ValueError("resource monitor clock must be timezone-aware")
        return {
            "cpu_count": cpu_count,
            "cpu_load_1m": load_1m,
            "memory_total_mb": memory_total_mb,
            "memory_available_mb": memory_available_mb,
            "disk_total_gb": disk_total_gb,
            "disk_available_gb": disk_available_gb,
            "observed_at": observed_at.astimezone(timezone.utc).isoformat(),
        }


def collect_resource_usage(
    monitor: HostResourceMonitor,
    workload_runtime: object,
    *,
    on_error: Optional[Callable[[str, BaseException], None]] = None,
) -> dict[str, object]:
    """Combine host telemetry with optional per-container runtime counters.

    Container-stat failures do not suppress the host heartbeat. The absence of
    per-container counters is explicit as a null workloads field.
    """
    sample = monitor.sample()
    storage_root_provider = getattr(workload_runtime, "storage_root", None)
    if callable(storage_root_provider):
        try:
            disk = shutil.disk_usage(storage_root_provider())
            sample["disk_total_gb"] = round(disk.total / (1024 ** 3), 3)
            sample["disk_available_gb"] = round(disk.free / (1024 ** 3), 3)
        except Exception as exc:
            # The Docker daemon's storage filesystem is authoritative for
            # writable-layer quotas. Unknown capacity must fail closed.
            sample["disk_total_gb"] = None
            sample["disk_available_gb"] = 0.0
            if on_error is not None:
                on_error("container-storage-capacity", exc)
    provider = getattr(workload_runtime, "resource_usage", None)
    if callable(provider):
        try:
            sample["workloads"] = provider()
        except Exception as exc:
            sample["workloads"] = None
            if on_error is not None:
                on_error("container-resource-usage", exc)
    return sample
