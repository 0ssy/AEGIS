import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


DASHBOARD = Path(__file__).resolve().parents[1] / "dashboard" / "index.html"


class TestDashboardScript(unittest.TestCase):
    def test_dashboard_inline_javascript_has_valid_syntax(self):
        html = DASHBOARD.read_text(encoding="utf-8")
        scripts = re.findall(
            r"<script(?:\s[^>]*)?>(.*?)</script>", html, flags=re.IGNORECASE | re.DOTALL
        )
        self.assertTrue(scripts, "dashboard/index.html has no inline script to check")

        node = shutil.which("node")
        self.assertIsNotNone(
            node,
            "Node.js is required to validate dashboard JavaScript syntax",
        )

        for index, script in enumerate(scripts, start=1):
            with self.subTest(script=index):
                with tempfile.NamedTemporaryFile(
                    "w", suffix=".js", encoding="utf-8", delete=False
                ) as handle:
                    handle.write(script)
                    script_path = Path(handle.name)
                try:
                    result = subprocess.run(
                        [node, "--check", str(script_path)],
                        capture_output=True,
                        text=True,
                    )
                finally:
                    script_path.unlink(missing_ok=True)
                self.assertEqual(
                    result.returncode,
                    0,
                    "dashboard/index.html inline script has invalid JavaScript syntax:\n"
                    + (result.stderr or result.stdout),
                )


if __name__ == "__main__":
    unittest.main()
