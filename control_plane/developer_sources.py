"""Pinned, local Git source integration for reproducible AEGIS builds.

The adapter accepts repositories only beneath configured build roots and checks
out immutable commit IDs into disposable worktrees. It never evaluates shell
commands, fetches arbitrary URLs, or stores credentials.
"""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import os
from typing import Callable, Iterable, Iterator


class GitSourceError(RuntimeError):
    """A source repository or pinned revision cannot be safely prepared."""


class GitSourceProvider:
    def __init__(
        self, *, allowed_roots: Iterable[str], executable: str = "git",
        timeout_seconds: float = 60.0,
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    ):
        roots = tuple(Path(root).expanduser().resolve(strict=True) for root in allowed_roots)
        if not roots or any(not root.is_dir() for root in roots):
            raise ValueError("allowed_roots must contain existing directories")
        if not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        resolved = shutil.which(executable) if "/" not in executable else executable
        self.allowed_roots = roots
        self.executable = resolved
        self.timeout_seconds = float(timeout_seconds)
        self.runner = runner

    def _repository(self, value: str) -> tuple[Path, Path]:
        if not isinstance(value, str) or not value.strip():
            raise GitSourceError("Git repository path is required")
        candidate = Path(value).expanduser()
        if candidate.is_symlink():
            raise GitSourceError("Git repository path must not be a symbolic link")
        try:
            repository = candidate.resolve(strict=True)
        except OSError as exc:
            raise GitSourceError("Git repository does not exist") from exc
        if not repository.is_dir() or not any(
            repository == root or root in repository.parents for root in self.allowed_roots
        ):
            raise GitSourceError("Git repository is outside configured build roots")
        root = next(root for root in self.allowed_roots if repository == root or root in repository.parents)
        result = self._run(["-C", str(repository), "rev-parse", "--show-toplevel"])
        try:
            top = Path(result.stdout.strip()).resolve(strict=True)
        except OSError as exc:
            raise GitSourceError("Git repository root could not be resolved") from exc
        if top != repository:
            raise GitSourceError("source path must identify the Git repository root")
        return repository, root

    def _run(self, arguments: list[str], *, cwd: str | None = None):
        if not self.executable:
            raise GitSourceError("Git executable is unavailable; install Git to use Git-backed services")
        try:
            result = self.runner(
                [self.executable, *arguments], cwd=cwd,
                capture_output=True, text=True, timeout=self.timeout_seconds,
                check=False, env=self._git_environment(),
            )
        except subprocess.TimeoutExpired as exc:
            raise GitSourceError("Git source operation exceeded its timeout") from exc
        except OSError as exc:
            raise GitSourceError("Git source operation could not be started") from exc
        if result.returncode != 0:
            raise GitSourceError("Git source operation failed")
        return result

    @staticmethod
    def _git_environment() -> dict[str, str]:
        # Git honors GIT_DIR, GIT_INDEX_FILE and GIT_CONFIG_* from its parent.
        # Those settings can silently redirect repository operations or make
        # local builds depend on the caller's injected Git configuration.
        environment = {
            key: value for key, value in os.environ.items()
            if not key.upper().startswith("GIT_")
        }
        environment["GIT_CONFIG_NOSYSTEM"] = "1"
        environment["GIT_CONFIG_GLOBAL"] = os.devnull
        environment["GIT_TERMINAL_PROMPT"] = "0"
        return environment

    @contextmanager
    def prepare(self, repository_path: str, revision: str) -> Iterator[str]:
        if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-fA-F]{40,64}", revision):
            raise GitSourceError("source revision must be a full commit SHA")
        repository, allowed_root = self._repository(repository_path)
        resolved = self._run([
            "-C", str(repository), "rev-parse", "--verify", revision.lower() + "^{commit}"
        ]).stdout.strip().lower()
        if resolved != revision.lower():
            raise GitSourceError("Git did not resolve the requested immutable commit")
        workspace = Path(tempfile.mkdtemp(prefix=".aegis-source-", dir=str(allowed_root)))
        checkout = workspace / "checkout"
        try:
            self._run(["-C", str(repository), "worktree", "add", "--detach", str(checkout), resolved])
            yield str(checkout)
        finally:
            try:
                self._run(["-C", str(repository), "worktree", "remove", "--force", str(checkout)])
            except GitSourceError:
                pass
            try:
                self._run(["-C", str(repository), "worktree", "prune"])
            except GitSourceError:
                pass
            shutil.rmtree(workspace, ignore_errors=True)
