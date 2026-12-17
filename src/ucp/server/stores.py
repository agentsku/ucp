"""Bounded production adapters: nonce replay cache, rate limiter, and outbox webhook dispatch.

In-memory idempotency, audit, and outbox stores are test doubles and live in `ucp.testing`
(BUG-04/05): they lose data across workers and restarts, so production code never defaults
to them.
"""

from __future__ import annotations

import asyncio
import logging
from collections import deque
from collections.abc import Awaitable, Callable
from threading import Lock
from typing import ClassVar

import httpx2
from moka_py import Moka

from ucp.core.clock import Clock, SystemClock
from ucp.jose import Signer, json_compact
from ucp.protocol.policy import SafeHTTPSHostPolicy
from ucp.protocol.webhooks import sign_order_webhook
from ucp.server.ports import (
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


async def _post_webhook(
    http: httpx2.AsyncClient, url: str, body: bytes, headers: dict[str, str]
) -> bool:
    """POST one signed webhook (SEC-18).

    Redirects are never followed (a 3xx is a failed delivery) and the response body is never read,
    so a hostile receiver cannot stream an unbounded reply into memory.
    """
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
    concurrency: int = 4,
    batch_size: int = 50,
) -> int:
    """Deliver pending outbox webhook events with SSRF checks, RFC 9421 signing, and retries.

    At most `concurrency` deliveries run at once (SEC-18), so one slow receiver cannot stall
    the batch and a large backlog cannot open unbounded connections.
    """
    if concurrency < 1:
        raise ValueError("concurrency must be at least 1")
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
                concurrency=concurrency,
                batch_size=batch_size,
            )
    clk = clock or SystemClock()
    policy = SafeHTTPSHostPolicy()
    gate = asyncio.Semaphore(concurrency)
    sent: list[str] = []

    async def deliver(event: OutboxEvent) -> None:
        async with gate:
            ok = await _deliver_outbox_event(
                event,
                http=http,
                signer=signer,
                clk=clk,
                policy=policy,
                max_retries=max_retries,
                backoff_base=backoff_base,
                sleep=sleep,
            )
        if ok:
            await outbox.mark_sent(event.event_id)
            sent.append(event.event_id)
        else:
            await outbox.mark_failed(event_id=event.event_id, max_attempts=max_attempts)

    async with asyncio.TaskGroup() as tasks:
        for event in await outbox.pending(limit=batch_size):
            tasks.create_task(deliver(event))
    return len(sent)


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
