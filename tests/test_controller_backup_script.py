import shutil
import subprocess
import unittest
from pathlib import Path


class TestScheduledControllerBackupScript(unittest.TestCase):
    def test_wrapper_has_valid_bash_syntax(self):
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("bash is unavailable")
        script = Path(__file__).resolve().parents[1] / "scripts" / "aegis-controller-backup.sh"
        result = subprocess.run(
            [bash, "-n", str(script)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_wrapper_stops_runtime_and_requests_paired_recovery_backup(self):
        script = (
            Path(__file__).resolve().parents[1]
            / "scripts"
            / "aegis-controller-backup.sh"
        ).read_text(encoding="utf-8")
        self.assertIn('systemctl stop "$AEGIS_CONTROLLER_RUNTIME_UNIT"', script)
        self.assertIn('systemctl start "$AEGIS_CONTROLLER_RUNTIME_UNIT"', script)
        self.assertIn("--controller-runtime-stopped", script)
        self.assertIn("--node-registry", script)
        self.assertIn("--desired-state-db", script)
        self.assertIn("--scheduler-db", script)


if __name__ == "__main__":
    unittest.main()
