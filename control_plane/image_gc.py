"""Reference-aware, bounded garbage collection for AEGIS-owned OCI build tags."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import re
import threading
from typing import Callable, Iterable, Optional, Protocol


_IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
_BUILD_TAG = re.compile(r"^aegis-build:[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


@dataclass(frozen=True)
class ManagedImage:
    image_id: str
    created_at: datetime
    tags: tuple[str, ...]


class ImageGarbageCollectionRuntime(Protocol):
    def list_managed_images(self) -> tuple[ManagedImage, ...]: ...
    def list_container_image_ids(self) -> frozenset[str]: ...
    def remove_managed_image_tag(self, tag: str, *, expected_image_id: str) -> None: ...


@dataclass(frozen=True)
class ImageGarbageCollectionResult:
    scanned_images: int
    protected_images: int
    in_use_images: int
    eligible_tags: tuple[str, ...]
    removed_tags: tuple[str, ...]
    dry_run: bool


class ImageGarbageCollector:
    """Remove only old AEGIS build tags not referenced by state or any container.

    The collector never invokes image prune, never force-removes an image, and
    never removes tags outside the strict aegis-build:<build-id> namespace.
    Docker remains the final guard: normal image removal refuses any remaining
    container references.
    """

    def __init__(
        self,
        runtime: ImageGarbageCollectionRuntime,
        *,
        protected_image_ids: Callable[[], Iterable[str]],
        retention_seconds: int = 30 * 24 * 60 * 60,
        max_tags_per_run: int = 20,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ):
        if not callable(protected_image_ids) or not callable(clock):
            raise ValueError("protected_image_ids and clock must be callable")
        if not isinstance(retention_seconds, int) or isinstance(retention_seconds, bool) or retention_seconds < 3600:
            raise ValueError("retention_seconds must be at least one hour")
        if not isinstance(max_tags_per_run, int) or isinstance(max_tags_per_run, bool) or not 1 <= max_tags_per_run <= 100:
            raise ValueError("max_tags_per_run must be between 1 and 100")
        self.runtime = runtime
        self.protected_image_ids = protected_image_ids
        self.retention_seconds = retention_seconds
        self.max_tags_per_run = max_tags_per_run
        self.clock = clock

    def run_once(self, *, dry_run: bool = False) -> ImageGarbageCollectionResult:
        if not isinstance(dry_run, bool):
            raise ValueError("dry_run must be a boolean")
        now = self.clock()
        if not isinstance(now, datetime) or now.tzinfo is None:
            raise ValueError("image garbage collector clock must be timezone-aware")
        now = now.astimezone(timezone.utc)

        protected = set(self.protected_image_ids())
        if any(not isinstance(image_id, str) or not _IMAGE_ID.fullmatch(image_id) for image_id in protected):
            raise ValueError("protected image provider returned an invalid immutable image ID")
        in_use = set(self.runtime.list_container_image_ids())
        if any(not isinstance(image_id, str) or not _IMAGE_ID.fullmatch(image_id) for image_id in in_use):
            raise ValueError("runtime returned an invalid container image ID")

        candidates = self.runtime.list_managed_images()
        eligible: list[tuple[str, str]] = []
        protected_count = 0
        in_use_count = 0
        for image in candidates:
            if not isinstance(image, ManagedImage) or not _IMAGE_ID.fullmatch(image.image_id):
                raise ValueError("runtime returned malformed managed image metadata")
            if not isinstance(image.created_at, datetime) or image.created_at.tzinfo is None:
                raise ValueError("managed image creation time must be timezone-aware")
            if image.image_id in protected:
                protected_count += 1
                continue
            if image.image_id in in_use:
                in_use_count += 1
                continue
            age = (now - image.created_at.astimezone(timezone.utc)).total_seconds()
            if age < self.retention_seconds:
                continue
            for tag in image.tags:
                if not isinstance(tag, str) or not _BUILD_TAG.fullmatch(tag):
                    continue
                eligible.append((image.image_id, tag))

        eligible.sort(key=lambda item: (item[0], item[1]))
        selected_pairs = tuple(eligible[: self.max_tags_per_run])
        selected = tuple(tag for _, tag in selected_pairs)
        removed: list[str] = []
        if not dry_run:
            for image_id, tag in selected_pairs:
                # Refresh both durable and container references immediately before
                # each mutation; the adapter also verifies that the tag still
                # resolves to the image ID inspected during candidate discovery.
                protected_now = set(self.protected_image_ids())
                if any(not isinstance(value, str) or not _IMAGE_ID.fullmatch(value) for value in protected_now):
                    raise ValueError("protected image provider returned an invalid immutable image ID")
                in_use_now = set(self.runtime.list_container_image_ids())
                if any(not isinstance(value, str) or not _IMAGE_ID.fullmatch(value) for value in in_use_now):
                    raise ValueError("runtime returned an invalid container image ID")
                if image_id in protected_now or image_id in in_use_now:
                    continue
                self.runtime.remove_managed_image_tag(tag, expected_image_id=image_id)
                removed.append(tag)
        return ImageGarbageCollectionResult(
            scanned_images=len(candidates),
            protected_images=protected_count,
            in_use_images=in_use_count,
            eligible_tags=selected,
            removed_tags=tuple(removed),
            dry_run=dry_run,
        )

    def run_forever(
        self,
        stop_event: threading.Event,
        *,
        interval_seconds: float = 6 * 60 * 60,
        on_error: Optional[Callable[[Exception], None]] = None,
    ) -> None:
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive")
        while not stop_event.is_set():
            try:
                self.run_once()
            except Exception as exc:
                if on_error is not None:
                    on_error(exc)
            stop_event.wait(interval_seconds)
