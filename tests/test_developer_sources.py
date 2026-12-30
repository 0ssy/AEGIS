import subprocess
import tempfile
import unittest
import os
from pathlib import Path

from control_plane.developer_sources import GitSourceError, GitSourceProvider


def clean_git_environment():
    environment = {
        key: value for key, value in os.environ.items()
        if not key.upper().startswith("GIT_")
    }
    environment.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
    })
    return environment


class GitSourceProviderTests(unittest.TestCase):
    def setUp(self):
        # Keep git's temporary repository beneath the writable workspace.
        # Packaged Windows sandboxes can deny git.exe writes under the OS temp
        # ACL even though the Python process can create the same directory.
        self.temp = tempfile.TemporaryDirectory(
            dir=Path(__file__).resolve().parents[1]
        )
        self.root = Path(self.temp.name)
        self.repository = self.root / "repository"
        self.repository.mkdir()
        self.run_git("init", "-q")
        self.run_git("config", "user.email", "tests@example.invalid")
        self.run_git("config", "user.name", "AEGIS tests")
        (self.repository / "app.txt").write_text("pinned source\n", encoding="utf-8")
        self.run_git("add", "app.txt")
        self.run_git("commit", "-q", "-m", "initial source")
        self.revision = self.run_git("rev-parse", "HEAD")
        self.provider = GitSourceProvider(allowed_roots=(str(self.root),))

    def tearDown(self):
        self.temp.cleanup()

    def run_git(self, *args):
        result = subprocess.run(
            ["git", "-C", str(self.repository), *args],
            capture_output=True, text=True, check=False,
            env=clean_git_environment(),
        )
        if result.returncode:
            self.fail(
                f"git command failed ({result.returncode}): {args!r}; "
                f"stderr={result.stderr.strip()!r}"
            )
        return result.stdout.strip()

    def test_prepare_checks_out_exact_commit_and_cleans_worktree(self):
        with self.provider.prepare(str(self.repository), self.revision) as context:
            context_path = Path(context)
            self.assertEqual((context_path / "app.txt").read_text(encoding="utf-8"), "pinned source\n")
            actual = subprocess.run(
                ["git", "-C", str(context_path), "rev-parse", "HEAD"],
                capture_output=True, text=True, check=True,
                env=clean_git_environment(),
            ).stdout.strip()
            self.assertEqual(actual, self.revision)
            self.assertTrue(context_path.is_dir())
        self.assertFalse(context_path.exists())
        worktrees = self.run_git("worktree", "list", "--porcelain")
        self.assertNotIn(str(context_path), worktrees)

    def test_rejects_branch_names_and_short_revisions(self):
        with self.assertRaisesRegex(GitSourceError, "full commit SHA"):
            with self.provider.prepare(str(self.repository), "main"):
                pass

    def test_rejects_repository_outside_allowed_roots(self):
        outside = tempfile.TemporaryDirectory()
        try:
            repo = Path(outside.name) / "repo"
            repo.mkdir()
            subprocess.run(
                ["git", "-C", str(repo), "init", "-q"], check=True,
                env=clean_git_environment(),
            )
            with self.assertRaisesRegex(GitSourceError, "outside configured build roots"):
                with self.provider.prepare(str(repo), self.revision):
                    pass
        finally:
            outside.cleanup()

    def test_rejects_repository_subdirectory(self):
        subdir = self.repository / "nested"
        subdir.mkdir()
        with self.assertRaisesRegex(GitSourceError, "repository root"):
            with self.provider.prepare(str(subdir), self.revision):
                pass


if __name__ == "__main__":
    unittest.main()
