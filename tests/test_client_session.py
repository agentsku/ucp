"""Phase 4: the consolidated client, one-call `pay()`, and profile-fetch hardening."""

from __future__ import annotations

import httpx2
import pytest

from ucp.client import (
    SafeProfileFetcher,
)
from ucp.core import UCPError

BASE = "https://shop.example"
LINE = [{"item": {"id": "sku-sneakers-42"}, "quantity": 1}]
COMMON = {
    "dev.ucp.common.location.search": [{"version": "2026-08-25"}],
    "dev.ucp.common.location.lookup": [{"version": "2026-08-25"}],
    "dev.ucp.common.ask": [{"version": "2026-08-25"}],
}


async def test_profile_fetches_have_a_per_host_budget_but_cache_hits_do_not():
    """Checks, in order:

    - One cached URL: served from cache, never limited.
    - Random paths on one host: budget exhausted.
    - Other hosts unaffected.
    """
    calls = 0

    def handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        return httpx2.Response(200, json={"n": calls}, headers={"cache-control": "max-age=60"})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as http:
        fetcher = SafeProfileFetcher(http=http, max_misses_per_host=2)
        for _ in range(5):
            await fetcher.fetch("https://agent.example/.well-known/ucp")
        await fetcher.fetch("https://agent.example/a")
        with pytest.raises(UCPError) as error:
            await fetcher.fetch("https://agent.example/b")
        assert error.value.reason == "rate_limited" and error.value.http_status == 429
        await fetcher.fetch("https://other.example/.well-known/ucp")
    assert calls == 3
