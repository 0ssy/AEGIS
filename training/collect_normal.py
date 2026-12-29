import json
import platform
import socket
import time

from datetime import datetime, timezone
from pathlib import Path

import psutil


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIRECTORY = PROJECT_ROOT / "data" / "raw" / "normal"

COLLECTION_INTERVAL = 5
TOP_PROCESSES_LIMIT = 10

PROCESS_TRACKERS = {}


def collect_processes():
    processes = []
    active_pids = set()

    for process in psutil.process_iter(["pid", "name", "memory_info"]):
        try:
            pid = process.info["pid"]
            active_pids.add(pid)

            tracked_process = PROCESS_TRACKERS.get(pid)

            if tracked_process is None:
                tracked_process = psutil.Process(pid)
                PROCESS_TRACKERS[pid] = tracked_process

            memory_info = process.info["memory_info"]

            if memory_info is None:
                continue

            memory_bytes = memory_info.rss

            processes.append({
                "pid": pid,
                "name": process.info["name"] or "Unknown",
                "memory_bytes": memory_bytes,
                "memory_mb": round(
                    memory_bytes / (1024 * 1024), 2
                ),
                "cpu_percent": tracked_process.cpu_percent(
                    interval=None
                )
            })

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess
        ):
            continue

    for pid in list(PROCESS_TRACKERS):
        if pid not in active_pids:
            PROCESS_TRACKERS.pop(pid, None)

    processes.sort(
        key=lambda item: item["memory_bytes"],
        reverse=True
    )

    return processes[:TOP_PROCESSES_LIMIT]


def collect_metrics():
    cpu_usage = psutil.cpu_percent(interval=None)
    memory = psutil.virtual_memory()
    disk = psutil.disk_usage(str(Path.home().anchor))

    processes = collect_processes()

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),

        "machine": {
            "hostname": socket.gethostname(),
            "operating_system": platform.system(),
            "os_release": platform.release(),
            "architecture": platform.machine()
        },

        "cpu": {
            "usage_percent": cpu_usage,
            "logical_cores": psutil.cpu_count(logical=True),
            "physical_cores": psutil.cpu_count(logical=False)
        },

        "memory": {
            "total_bytes": memory.total,
            "available_bytes": memory.available,
            "used_bytes": memory.used,
            "usage_percent": memory.percent
        },

        "disk": {
            "total_bytes": disk.total,
            "used_bytes": disk.used,
            "free_bytes": disk.free,
            "usage_percent": disk.percent
        },

        "processes": processes
    }


def main():
    DATA_DIRECTORY.mkdir(parents=True, exist_ok=True)

    session_id = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    output_file = DATA_DIRECTORY / f"normal_{session_id}.jsonl"

    print("=" * 45)
    print("       AEGIS NORMAL DATA COLLECTOR")
    print("=" * 45)
    print(f"Machine: {socket.gethostname()}")
    print(f"Interval: {COLLECTION_INTERVAL} seconds")
    print(f"Output: {output_file}")
    print("Mode: NORMAL OBSERVATION")
    print("Do not deliberately stress the machine.")
    print("Press CTRL+C to stop.\n")

    # Prime CPU measurement before the first sample.
    psutil.cpu_percent(interval=None)

    try:
        with output_file.open("a", encoding="utf-8") as file:

            while True:
                cycle_start = time.monotonic()

                telemetry = collect_metrics()

                file.write(json.dumps(telemetry) + "\n")
                file.flush()

                print(
                    f"[{telemetry['timestamp']}] "
                    f"CPU: {telemetry['cpu']['usage_percent']}% | "
                    f"RAM: {telemetry['memory']['usage_percent']}% | "
                    f"Disk: {telemetry['disk']['usage_percent']}% | "
                    f"Processes: {len(telemetry['processes'])}"
                )

                elapsed = time.monotonic() - cycle_start
                remaining = COLLECTION_INTERVAL - elapsed

                if remaining > 0:
                    time.sleep(remaining)

    except KeyboardInterrupt:
        print("\nCollection stopped.")

    finally:
        print(f"Dataset saved to: {output_file}")


if __name__ == "__main__":
    main()
