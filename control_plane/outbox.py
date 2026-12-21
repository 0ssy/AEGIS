"""At-least-once delivery from the durable control-plane command outbox."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from .agent_commands import AgentCommandInbox, CommandAcceptance, IdempotencyConflictError
from .state_store import OutboxLease, OutboxLeaseError, SQLiteStateRepository


@dataclass(frozen=True)
class OutboxDeliveryResult:
    command_id: str
    status: str
    duplicate: bool = False
    error: str | None = None
    acceptance: CommandAcceptance | None = None


class OutboxDispatcher:
    """Lease and deliver outbox commands to local node inboxes.

    Delivery is at-least-once. If the dispatcher crashes after the node inbox
    commits but before the outbox is acknowledged, a later lease owner retries
    the same command and the node inbox's idempotency check suppresses it.
    """

    def __init__(
        self,
        repository: SQLiteStateRepository,
        *,
        current_controller: Callable[[], tuple[str, int]],
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self.repository = repository
        self.current_controller = current_controller
        self.clock = clock

    def dispatch_once(
        self,
        worker_id: str,
        *,
        inbox_for_node: Callable[[str], AgentCommandInbox],
        limit: int = 32,
        lease_seconds: int = 30,
        max_attempts: int = 8,
        command_ids: tuple[str, ...] | None = None,
    ) -> tuple[OutboxDeliveryResult, ...]:
        now = self.clock()
        leases = self.repository.claim_outbox(
            worker_id, limit=limit, lease_seconds=lease_seconds,
            command_ids=command_ids, now=now
        )
        results = []
        for lease in leases:
            results.append(
                self._deliver(lease, inbox_for_node=inbox_for_node, max_attempts=max_attempts)
            )
        return tuple(results)

    def _deliver(
        self,
        lease: OutboxLease,
        *,
        inbox_for_node: Callable[[str], AgentCommandInbox],
        max_attempts: int,
    ) -> OutboxDeliveryResult:
        command = lease.command
        now = self.clock()
        try:
            controller_id, controller_epoch = self.current_controller()
            acceptance = inbox_for_node(command.target_node_id).accept(
                command,
                current_controller_id=controller_id,
                current_controller_epoch=controller_epoch,
                now=now,
            )
        except (PermissionError, ValueError, IdempotencyConflictError, KeyError) as exc:
            try:
                self.repository.dead_letter_outbox(
                    command.command_id, lease.worker_id, str(exc), now=self.clock()
                )
            except OutboxLeaseError:
                return OutboxDeliveryResult(
                    command.command_id, "DELIVERY_UNCONFIRMED", error=str(exc)[:2000]
                )
            return OutboxDeliveryResult(command.command_id, "DEAD_LETTER", error=str(exc)[:2000])
        except Exception as exc:
            try:
                status = self.repository.release_outbox(
                    command.command_id, lease.worker_id, str(exc),
                    max_attempts=max_attempts, now=self.clock(),
                )
            except OutboxLeaseError:
                status = "DELIVERY_UNCONFIRMED"
            return OutboxDeliveryResult(command.command_id, status, error=str(exc)[:2000])

        try:
            self.repository.acknowledge_outbox(
                command.command_id, lease.worker_id, now=self.clock()
            )
        except Exception as exc:
            # The node may already have committed. Leave the expired lease to
            # be reclaimed and safely redelivered using inbox idempotency.
            return OutboxDeliveryResult(
                command.command_id, "DELIVERY_UNCONFIRMED",
                duplicate=acceptance.duplicate, error=str(exc)[:2000],
                acceptance=acceptance,
            )
        return OutboxDeliveryResult(
            command.command_id, "DELIVERED",
            duplicate=acceptance.duplicate, acceptance=acceptance,
        )
