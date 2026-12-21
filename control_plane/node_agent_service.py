"""Supervised polling and heartbeat loop for a local AEGIS node agent."""
from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable, Mapping, Optional

from .node_agent import NodeAgent, AgentRunResult
from .remote_agent_transport import NodeHeartbeat

_LOG = logging.getLogger(__name__)


class NodeAgentService:
    """Run command execution, acknowledgement flushing, and scheduled heartbeats.

    The service is intentionally independent of HTTP server lifecycle and OS
    service managers. A daemon entry point or external supervisor owns those.
    """

    def __init__(
        self,
        agent: NodeAgent,
        *,
        heartbeat_sink: Optional[Callable[[NodeHeartbeat], Any]] = None,
        poll_interval_seconds: float = 1.0,
        heartbeat_interval_seconds: float = 15.0,
        capabilities: tuple[str, ...] = (),
        health_provider: Optional[Callable[[], Mapping[str, Any]]] = None,
        on_error: Optional[Callable[[Exception], None]] = None,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ):
        if poll_interval_seconds <= 0 or heartbeat_interval_seconds <= 0:
            raise ValueError("poll and heartbeat intervals must be positive")
        if not isinstance(capabilities, tuple) or any(
            not isinstance(item, str) or not item.strip() for item in capabilities
        ):
            raise ValueError("capabilities must be a tuple of non-empty strings")
        self.agent = agent
        self.heartbeat_sink = heartbeat_sink
        self.poll_interval_seconds = poll_interval_seconds
        self.heartbeat_interval_seconds = heartbeat_interval_seconds
        self.capabilities = capabilities
        self.health_provider = health_provider or (lambda: {})
        self.on_error = on_error or (lambda exc: _LOG.exception("AEGIS node-agent service error", exc_info=exc))
        self.monotonic_clock = monotonic_clock
        self._next_heartbeat = 0.0
        self._lock = threading.Lock()

    def run_once(self) -> tuple[AgentRunResult, ...]:
        if not self._lock.acquire(blocking=False):
            return ()
        try:
            results: tuple[AgentRunResult, ...] = ()
            try:
                results = self.agent.run_once()
            except Exception as exc:
                self.on_error(exc)
            now = self.monotonic_clock()
            if self.heartbeat_sink is not None and now >= self._next_heartbeat:
                try:
                    self.agent.send_heartbeat(
                        self.heartbeat_sink,
                        capabilities=self.capabilities,
                        health=self.health_provider(),
                    )
                except Exception as exc:
                    self.on_error(exc)
                finally:
                    self._next_heartbeat = now + self.heartbeat_interval_seconds
            return results
        finally:
            self._lock.release()

    def run_forever(self, stop_event: threading.Event) -> None:
        """Poll until shutdown is requested; each cycle is independently guarded."""
        while not stop_event.is_set():
            self.run_once()
            stop_event.wait(self.poll_interval_seconds)
