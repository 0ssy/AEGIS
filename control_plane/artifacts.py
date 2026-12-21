"""Content-addressed OCI image bundles for authenticated remote node delivery."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Callable, Mapping, Optional


class ArtifactError(RuntimeError):
    pass


class ArtifactNotFoundError(ArtifactError):
    pass


@dataclass(frozen=True)
class ArtifactManifest:
    artifact_id: str
    bundle_digest: str
    size_bytes: int
    media_type: str = "application/vnd.aegis.oci-image-archive.v1+tar"

    IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
    BUNDLE_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
    MEDIA_TYPE = "application/vnd.aegis.oci-image-archive.v1+tar"

    def __post_init__(self):
        if not isinstance(self.artifact_id, str) or not self.IMAGE_ID.fullmatch(self.artifact_id):
            raise ValueError("artifact_id must be a sha256 image ID")
        if not isinstance(self.bundle_digest, str) or not self.BUNDLE_DIGEST.fullmatch(self.bundle_digest):
            raise ValueError("bundle_digest must be a sha256 digest")
        if (
            not isinstance(self.size_bytes, int) or isinstance(self.size_bytes, bool)
            or self.size_bytes < 1
        ):
            raise ValueError("size_bytes must be a positive integer")
        if self.media_type != self.MEDIA_TYPE:
            raise ValueError("unsupported artifact media type")

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> "ArtifactManifest":
        if not isinstance(value, Mapping) or set(value) != {
            "artifact_id", "bundle_digest", "size_bytes", "media_type"
        }:
            raise ValueError("artifact manifest fields are invalid")
        return cls(
            artifact_id=value["artifact_id"],
            bundle_digest=value["bundle_digest"],
            size_bytes=value["size_bytes"],
            media_type=value["media_type"],
        )


class ArtifactStore:
    """Private filesystem content store addressed by the SHA-256 of each bundle."""

    DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")

    def __init__(self, root: str, *, max_bundle_bytes: int = 10 * 1024**3):
        if not isinstance(root, str) or not root.strip():
            raise ValueError("artifact store root is required")
        if (
            not isinstance(max_bundle_bytes, int) or isinstance(max_bundle_bytes, bool)
            or max_bundle_bytes < 1
        ):
            raise ValueError("max_bundle_bytes must be positive")
        self.root = Path(root).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass
        self.max_bundle_bytes = max_bundle_bytes

    def _path(self, digest: str) -> Path:
        if not isinstance(digest, str) or not self.DIGEST.fullmatch(digest):
            raise ValueError("artifact digest is invalid")
        return self.root / (digest.split(":", 1)[1] + ".tar")

    def put_bundle(self, artifact_id: str, source_path: str) -> ArtifactManifest:
        if not isinstance(artifact_id, str) or not ArtifactManifest.IMAGE_ID.fullmatch(artifact_id):
            raise ValueError("artifact_id must be a sha256 image ID")
        source = Path(source_path)
        if source.is_symlink() or not source.is_file():
            raise ValueError("artifact source must be a regular non-symlink file")
        size = source.stat().st_size
        if size < 1 or size > self.max_bundle_bytes:
            raise ValueError("artifact bundle is empty or exceeds the configured size limit")
        descriptor, temporary = tempfile.mkstemp(prefix=".aegis-artifact-", dir=self.root)
        digest = hashlib.sha256()
        copied = 0
        try:
            with os.fdopen(descriptor, "wb") as output, source.open("rb") as input_file:
                while True:
                    chunk = input_file.read(1024 * 1024)
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > self.max_bundle_bytes:
                        raise ValueError("artifact bundle exceeds the configured size limit")
                    digest.update(chunk)
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
            if copied != size:
                raise ArtifactError("artifact source changed while it was being imported")
            bundle_digest = "sha256:" + digest.hexdigest()
            destination = self._path(bundle_digest)
            if destination.exists():
                temporary_digest, existing_size = self._hash_file(destination)
                if temporary_digest != bundle_digest or existing_size != copied:
                    raise ArtifactError("existing content-addressed artifact failed integrity verification")
                os.unlink(temporary)
            else:
                try:
                    os.chmod(temporary, 0o600)
                except OSError:
                    pass
                os.replace(temporary, destination)
            return ArtifactManifest(artifact_id, bundle_digest, copied)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    @staticmethod
    def _hash_file(path: Path) -> tuple[str, int]:
        digest = hashlib.sha256()
        size = 0
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                digest.update(chunk)
        return "sha256:" + digest.hexdigest(), size

    def get_bundle(self, digest: str) -> tuple[Path, int]:
        path = self._path(digest)
        if not path.is_file() or path.is_symlink():
            raise ArtifactNotFoundError("artifact bundle was not found")
        actual_digest, size = self._hash_file(path)
        if actual_digest != digest or size > self.max_bundle_bytes:
            raise ArtifactError("stored artifact failed integrity verification")
        return path, size

    def delete(self, digest: str) -> bool:
        path = self._path(digest)
        try:
            path.unlink()
            return True
        except FileNotFoundError:
            return False


class OCIImageExporter:
    """Export an already-built immutable local OCI image into the artifact store."""

    def __init__(
        self,
        store: ArtifactStore,
        *,
        executable: str = "docker",
        timeout_seconds: float = 900.0,
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    ):
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        resolved = shutil.which(executable) if "/" not in executable else executable
        if not resolved:
            raise ArtifactError(f"OCI runtime executable not found: {executable}")
        self.store = store
        self.executable = resolved
        self.timeout_seconds = timeout_seconds
        self.runner = runner

    def export(self, artifact_id: str) -> ArtifactManifest:
        if not isinstance(artifact_id, str) or not ArtifactManifest.IMAGE_ID.fullmatch(artifact_id):
            raise ValueError("artifact_id must be a sha256 image ID")
        descriptor, temporary = tempfile.mkstemp(
            prefix="aegis-export-", suffix=".tar", dir=self.store.root
        )
        os.close(descriptor)
        try:
            result = self.runner(
                [self.executable, "image", "save", "--output", temporary, artifact_id],
                capture_output=True, text=True, timeout=self.timeout_seconds, check=False,
            )
            if result.returncode:
                raise ArtifactError(
                    (result.stderr or result.stdout or "OCI image export failed")[:2000]
                )
            return self.store.put_bundle(artifact_id, temporary)
        except subprocess.TimeoutExpired as exc:
            raise ArtifactError("OCI image export timed out") from exc
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

class OCIImageLoader:
    """Fetch, verify, and load a remote OCI archive before agent execution."""

    def __init__(
        self,
        client,
        *,
        executable: str = "docker",
        cache_dir: str,
        timeout_seconds: float = 900.0,
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    ):
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        resolved = shutil.which(executable) if "/" not in executable else executable
        if not resolved:
            raise ArtifactError(f"OCI runtime executable not found: {executable}")
        self.client = client
        self.executable = resolved
        self.cache_dir = Path(cache_dir).expanduser().resolve()
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.cache_dir, 0o700)
        except OSError:
            pass
        self.timeout_seconds = timeout_seconds
        self.runner = runner

    def ensure(self, manifest: ArtifactManifest | Mapping[str, object]) -> None:
        value = manifest if isinstance(manifest, ArtifactManifest) else ArtifactManifest.from_dict(manifest)
        inspected = self.runner(
            [self.executable, "image", "inspect", value.artifact_id],
            capture_output=True, text=True, timeout=min(self.timeout_seconds, 30), check=False,
        )
        if inspected.returncode == 0:
            return
        bundle_path = self.client.fetch(value, str(self.cache_dir))
        try:
            loaded = self.runner(
                [self.executable, "image", "load", "--input", str(bundle_path)],
                capture_output=True, text=True, timeout=self.timeout_seconds, check=False,
            )
            if loaded.returncode:
                raise ArtifactError(
                    (loaded.stderr or loaded.stdout or "OCI image load failed")[:2000]
                )
            verified = self.runner(
                [self.executable, "image", "inspect", value.artifact_id],
                capture_output=True, text=True, timeout=min(self.timeout_seconds, 30), check=False,
            )
            if verified.returncode:
                raise ArtifactError("loaded OCI archive does not contain the declared image ID")
        except subprocess.TimeoutExpired as exc:
            raise ArtifactError("OCI image load or verification timed out") from exc
        finally:
            try:
                bundle_path.unlink()
            except FileNotFoundError:
                pass
