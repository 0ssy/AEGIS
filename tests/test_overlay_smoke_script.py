import shutil
import subprocess
import unittest
from pathlib import Path


class OverlaySmokeScriptTests(unittest.TestCase):
    def test_two_node_overlay_smoke_script_has_valid_bash_syntax(self):
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("bash is not installed")
        try:
            subprocess.run([bash, "--version"], capture_output=True, text=True, check=True)
        except (OSError, subprocess.SubprocessError) as exc:
            self.skipTest(f"bash is installed but cannot execute on this Windows host: {exc}")
        script = Path(__file__).resolve().parents[1] / "scripts" / "verify_overlay_network.sh"
        result = subprocess.run(
            [bash, "-n", str(script)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
