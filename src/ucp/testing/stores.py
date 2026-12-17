"""In-memory test doubles for the server's persistence ports (BUG-04/05).

Never use these in production: they are per-process and lose state on restart.
`PipelineConfig.production()` rejects them.
"""

from __future__ import annotations

import asyncio
from collections import deque
from copy import deepcopy
from dataclasses import replace
from typing import Any, ClassVar

from ucp.core.clock import Clock, SystemClock
from ucp.core.errors import StoreUnavailableError
from ucp.server.ports import AuditEntry, IdempotencyRecord, OutboxEvent


class FakeIdempotencyStore:
    """Single-event-loop in-memory `IdempotencyStore` test double.

    An expired in-progress lease can be taken over; live reservations and completed responses
    are never evicted to make room (the store refuses new keys instead).
    """

    is_in_memory: ClassVar[bool] = True

    def __init__(
        self,
        *,
        clock: Clock | None = None,
        fail_closed_test: bool = False,
        max_entries: int = 16384,
    ) -> None:
        self._clock = clock or SystemClock()
        self._max_entries = max_entries
        self._records: dict[tuple[str, str, str], IdempotencyRecord] = {}
        self._lock = asyncio.Lock()
        self.fail_closed_test = fail_closed_test

    def _is_expired(self, record: IdempotencyRecord, now: float) -> bool:
        if record.state == "in_progress":
            return now >= min(record.expires_at, record.lease_until)
        return now >= record.expires_at

    def _prune_expired(self, now: float) -> None:
        expired = [k for k, r in self._records.items() if self._is_expired(r, now)]
        for k in expired:
            del self._records[k]

    async def reserve(
        self,
        *,
        caller: str,
        operation: str,
        key: str,
        body_hash: bytes,
        expires_at: float,
        lease: str = "",
    ) -> IdempotencyRecord | None:
        """Atomically reserve an idempotency key or return an active existing record.

        Live reservations and completed responses are never evicted to make room.
        """
        if self.fail_closed_test:
            raise StoreUnavailableError("Idempotency store is unavailable")
        compound = (caller, operation, key)
        async with self._lock:
            now = self._clock.utc_now().timestamp()
            existing = self._records.get(compound)
            if existing is not None:
                if not self._is_expired(existing, now):
                    return deepcopy(existing)
                del self._records[compound]
            if len(self._records) >= self._max_entries:
                self._prune_expired(now)
            if expires_at <= now or len(self._records) >= self._max_entries:
                raise StoreUnavailableError("Cannot retain idempotency reservation")
            self._records[compound] = IdempotencyRecord(
                caller=caller,
                operation=operation,
                key=key,
                body_hash=body_hash,
                state="in_progress",
                response=None,
                expires_at=expires_at,
                lease=lease,
                lease_until=now + 120,
            )
            return None

    async def release(self, *, caller: str, operation: str, key: str, lease: str) -> None:
        """Drop an in-progress reservation if `lease` still owns it."""
        async with self._lock:
            compound = (caller, operation, key)
            existing = self._records.get(compound)
            if existing and existing.state == "in_progress" and existing.lease == lease:
                del self._records[compound]

    async def complete(
        self,
        *,
        caller: str,
        operation: str,
        key: str,
        response: dict[str, Any],
        lease: str = "",
    ) -> None:
        """Mark a reserved idempotency key complete and store its response."""
        if self.fail_closed_test:
            raise StoreUnavailableError("Idempotency store is unavailable")
        compound = (caller, operation, key)
        async with self._lock:
            now = self._clock.utc_now().timestamp()
            existing = self._records.get(compound)
            if (
                not existing
                or self._is_expired(existing, now)
                or existing.lease != lease
                or existing.state != "in_progress"
            ):
                raise StoreUnavailableError("Lost idempotency lease")
            self._records[compound] = replace(
                existing,
                state="done",
                response=deepcopy(response),
                lease="",
                lease_until=0,
            )


class FakeAuditStore:
    """Bounded append-only in-memory `AuditStore` (prevents unbounded RAM growth)."""

    is_in_memory: ClassVar[bool] = True

    def __init__(self, *, max_entries: int = 10_000) -> None:
        self.entries: deque[AuditEntry] = deque(maxlen=max_entries)

    async def record(self, entry: AuditEntry) -> None:
        """Append `entry` to the bounded audit log."""
        self.entries.append(entry)


class FakeOutboxStore:
    """In-memory transactional outbox store."""

    is_in_memory: ClassVar[bool] = True

    def __init__(self) -> None:
        self._events: dict[str, OutboxEvent] = {}

    async def enqueue(self, event: OutboxEvent) -> None:
        """Store an outbound webhook event for delivery."""
        self._events.setdefault(event.event_id, deepcopy(event))

    async def pending(self, *, limit: int = 50) -> list[OutboxEvent]:
        """Return up to `limit` undelivered events."""
        return deepcopy(
            [e for e in self._events.values() if not e.delivered and not e.dead_letter][:limit]
        )

    async def mark_failed(self, event_id: str, *, max_attempts: int) -> None:
        """Count a failed delivery; dead-letter the event after `max_attempts`."""
        ev = self._events[event_id]
        self._events[event_id] = replace(
            ev, attempts=ev.attempts + 1, dead_letter=ev.attempts + 1 >= max_attempts
        )

    async def mark_sent(self, event_id: str) -> None:
        """Mark `event_id` delivered."""
        ev = self._events.get(event_id)
        if ev is not None:
            self._events[event_id] = replace(ev, attempts=ev.attempts + 1, delivered=True)


__all__ = ["FakeAuditStore", "FakeIdempotencyStore", "FakeOutboxStore"]
