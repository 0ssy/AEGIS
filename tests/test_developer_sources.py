import subprocess
import tempfile
import unittest
from pathlib import Path

from control_plane.developer_sources import GitSourceError, GitSourceProvider


class GitSourceProviderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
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
            capture_output=True, text=True, check=True,
        )
        return result.stdout.strip()

    def test_prepare_checks_out_exact_commit_and_cleans_worktree(self):
        with self.provider.prepare(str(self.repository), self.revision) as context:
            context_path = Path(context)
            self.assertEqual((context_path / "app.txt").read_text(encoding="utf-8"), "pinned source\n")
            actual = subprocess.run(
                ["git", "-C", str(context_path), "rev-parse", "HEAD"],
                capture_output=True, text=True, check=True,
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
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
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
