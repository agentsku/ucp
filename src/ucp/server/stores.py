"""In-memory reference adapters for server ports (idempotency, audit, outbox, rate limiting)."""

from __future__ import annotations

import asyncio
import logging
from collections import deque
from collections.abc import Awaitable, Callable
from copy import deepcopy
from dataclasses import replace
from threading import Lock
from typing import Any, ClassVar

import httpx2
from moka_py import Moka

from ucp.core.clock import Clock, SystemClock
from ucp.core.errors import StoreUnavailableError
from ucp.jose import Signer, json_compact
from ucp.protocol.policy import SafeHTTPSHostPolicy
from ucp.protocol.webhooks import sign_order_webhook
from ucp.server.ports import (
    AuditEntry,
    IdempotencyRecord,
    OutboxEvent,
    OutboxStore,
)


class MokaReplayCache:
    """Thread-safe RFC 9421 nonce `ReplayCache` (SEC-17) over an LRU `Moka` cache.

    LRU admission (not TinyLFU) guarantees every nonce is recorded; `get_with` makes the
    check-and-insert atomic. Per-process only: share a store across workers in production.
    """

    def __init__(self, *, ttl_seconds: float = 360.0, max_entries: int = 100_000) -> None:
        self._ttl = ttl_seconds
        self._seen: Moka[str, object] = Moka(max(1, max_entries), ttl=ttl_seconds, policy="lru")

    def first_use(self, key: str, ttl: float) -> bool:
        """Record `key`; False when it was already seen within the TTL window."""
        if ttl > self._ttl:
            raise ValueError("Replay window exceeds the cache TTL")
        marker = object()
        return self._seen.get_with(key, lambda: marker) is marker


class InMemoryIdempotencyStore:
    """Single-event-loop in-memory `IdempotencyStore` for tests and single-process dev."""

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
        """Atomically reserve an idempotency key or return an active existing record."""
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
            # Never evict a live reservation or a completed response to make room.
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


class InMemoryAuditStore:
    """Bounded append-only in-memory `AuditStore` (prevents unbounded RAM growth)."""

    is_in_memory: ClassVar[bool] = True

    def __init__(self, *, max_entries: int = 10_000) -> None:
        self.entries: deque[AuditEntry] = deque(maxlen=max_entries)

    async def record(self, entry: AuditEntry) -> None:
        """Append `entry` to the bounded audit log."""
        self.entries.append(entry)


class InMemoryOutboxStore:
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
        ev = self._events[event_id]
        self._events[event_id] = replace(
            ev, attempts=ev.attempts + 1, dead_letter=ev.attempts + 1 >= max_attempts
        )

    async def mark_sent(self, event_id: str) -> None:
        """Mark `event_id` delivered."""
        ev = self._events.get(event_id)
        if ev is not None:
            self._events[event_id] = replace(ev, attempts=ev.attempts + 1, delivered=True)


async def _post_webhook(
    http: httpx2.AsyncClient, url: str, body: bytes, headers: dict[str, str]
) -> bool:
    from ucp.client.profile_fetcher import check_transport

    check_transport(http, url)
    async with (
        asyncio.timeout(10),
        http.stream("POST", url, content=body, headers=headers, follow_redirects=False) as resp,
    ):
        return 200 <= resp.status_code < 300


async def _deliver_outbox_event(
    event: OutboxEvent,
    *,
    http: httpx2.AsyncClient,
    signer: Signer,
    clk: Clock,
    policy: SafeHTTPSHostPolicy,
    max_retries: int,
    backoff_base: float,
    sleep: Callable[[float], Awaitable[None]],
) -> bool:
    try:
        policy.validate_merchant_host(event.destination_url)
        body = json_compact(event.payload)
        headers = await sign_order_webhook(
            url=event.destination_url,
            body=body,
            signer=signer,
            webhook_id=event.event_id,
            timestamp=int(clk.utc_now().timestamp()),
        )
        for attempt in range(max_retries + 1):
            try:
                if await _post_webhook(http, event.destination_url, body, headers):
                    return True
            except httpx2.HTTPError:
                if attempt >= max_retries:
                    return False
            if attempt < max_retries:
                await sleep(backoff_base * (2**attempt))
        return False
    except Exception:
        logging.getLogger(__name__).exception("Webhook delivery failed")
        return False


async def dispatch_outbox(
    outbox: OutboxStore,
    *,
    http: httpx2.AsyncClient | None = None,
    max_attempts: int = 5,
    signer: Signer,
    clock: Clock | None = None,
    max_retries: int = 2,
    backoff_base: float = 0.1,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> int:
    """Deliver pending outbox webhook events with SSRF checks, RFC 9421 signing, and retries."""
    if http is None:
        from ucp.client.profile_fetcher import make_guarded_client

        async with make_guarded_client() as client:
            return await dispatch_outbox(
                outbox,
                http=client,
                signer=signer,
                clock=clock,
                max_retries=max_retries,
                max_attempts=max_attempts,
                backoff_base=backoff_base,
                sleep=sleep,
            )
    clk = clock or SystemClock()
    policy = SafeHTTPSHostPolicy()
    sent_count = 0
    for event in await outbox.pending():
        if await _deliver_outbox_event(
            event,
            http=http,
            signer=signer,
            clk=clk,
            policy=policy,
            max_retries=max_retries,
            backoff_base=backoff_base,
            sleep=sleep,
        ):
            await outbox.mark_sent(event.event_id)
            sent_count += 1
        else:
            await outbox.mark_failed(event_id=event.event_id, max_attempts=max_attempts)
    return sent_count


class SlidingWindowRateLimiter:
    """Thread-safe Moka TinyLFU per-caller sliding-window rate limiter."""

    is_in_memory: ClassVar[bool] = True

    def __init__(
        self,
        *,
        max_requests: int = 120,
        window_seconds: float = 60.0,
        clock: Clock | None = None,
        max_callers: int = 4096,
    ) -> None:
        self._max = max_requests
        self._window = window_seconds
        self._clock = clock or SystemClock()
        self._lock = Lock()
        self._hits: Moka[str, deque[float]] = Moka(max(1, max_callers))

    async def allow(self, key: str) -> bool:
        """Return True and record a hit if `key` is below the window limit."""
        with self._lock:
            now = self._clock.now()
            cutoff = now - self._window
            bucket = self._hits.get(key)
            if bucket is None:
                bucket = deque()
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self._max:
                return False
            bucket.append(now)
            self._hits.set(key, bucket, ttl=self._window)
            return True
