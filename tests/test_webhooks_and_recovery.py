"""Phase 3C: caller-bound webhooks (SEC-08), bounded delivery (SEC-18)."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx2
import pytest

from ucp import LocalSigner, MerchantApp, RequestContext
from ucp.core import UCPError
from ucp.protocol import webhook_matches_caller
from ucp.server import Call, Handler, OutboxEvent, PipelineResponse, dispatch_outbox
from ucp.testing import (
    FakeAgentIdentity,
    FakeCatalogPort,
    FakeIdempotencyStore,
    FakeOutboxStore,
    StaticProfileFetcher,
)
from ucp.transports import RESTTransport

BASE = "https://shop.example"


@pytest.mark.parametrize(
    ("webhook", "caller", "ok"),
    [
        ("https://agent.example/hooks", "https://agent.example/.well-known/ucp", True),
        ("https://hooks.agent.example/x", "https://agent.example/.well-known/ucp", True),
        ("https://victim.example/hooks", "https://agent.example/.well-known/ucp", False),
        ("https://evilagent.example/x", "https://agent.example/.well-known/ucp", False),
        ("https://agent.example.evil.test/x", "https://agent.example/p", False),
        ("https://[::1/x", "https://agent.example/p", False),
        ("https://agent.example/x", "anonymous", False),
    ],
)
def test_webhook_must_be_hosted_by_the_caller(webhook, caller, ok):
    assert webhook_matches_caller(webhook, caller) is ok


async def _negotiate_with_webhook(webhook: str) -> RequestContext:
    agent = FakeAgentIdentity.create()
    doc = agent.profile_document()
    doc["ucp"]["capabilities"]["dev.ucp.shopping.order"] = [
        {"version": "2026-08-25", "config": {"webhook_url": webhook}}
    ]
    seen: list[RequestContext] = []

    async def capture(call: Call, nxt: Handler) -> PipelineResponse:
        seen.append(call.ctx)
        return await nxt(call)

    class Orders:
        def permalink(self, order_id: str, ctx: RequestContext) -> str:
            return f"{BASE}/orders/{order_id}"

        async def put(self, order: dict[str, Any], ctx: RequestContext) -> None:
            return None

        async def get(self, order_id: str, ctx: RequestContext) -> dict[str, Any]:
            return {}

    app = MerchantApp(
        base_url=BASE,
        profile_fetcher=StaticProfileFetcher({agent.profile_url: doc}),
        idempotency=FakeIdempotencyStore(),
        catalog=FakeCatalogPort(),
        order=Orders(),
        middleware=[capture],
    )
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as http:
        await RESTTransport(http, signer=agent.key, max_retries=0).invoke(
            endpoint=f"{BASE}/ucp",
            operation="search_catalog",
            payload={"catalog": {"query": "x"}},
            agent_profile_url=agent.profile_url,
        )
    return seen[0]


async def test_negotiation_binds_the_order_webhook_to_the_caller():
    ctx = await _negotiate_with_webhook("https://hooks.agent.example/orders")
    assert ctx.webhook_url == "https://hooks.agent.example/orders"
    with pytest.raises(UCPError) as error:
        await _negotiate_with_webhook("https://victim.example/orders")
    assert error.value.http_status == 400 and error.value.reason == "invalid_profile"


async def test_outbox_delivery_is_bounded_and_never_follows_redirects():
    outbox = FakeOutboxStore()
    for n in range(6):
        await outbox.enqueue(
            OutboxEvent(f"evt_{n}", f"https://agent.example/hooks/{n}", {"n": n}, created_at=0)
        )
    in_flight = peak = 0
    release = asyncio.Event()

    async def handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        if peak >= 2:
            release.set()
        await release.wait()
        in_flight -= 1
        if request.url.path.endswith("/5"):
            return httpx2.Response(302, headers={"location": "http://169.254.169.254/"})
        return httpx2.Response(204)

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as http:
        sent = await dispatch_outbox(
            outbox,
            http=http,
            signer=LocalSigner.generate(kid="shop"),
            concurrency=2,
            max_retries=0,
            max_attempts=1,
        )
    assert sent == 5 and peak == 2  # parallel, but never more than `concurrency`
    assert await outbox.pending() == []  # the redirected event is dead-lettered, not followed
    with pytest.raises(ValueError, match="concurrency"):
        await dispatch_outbox(
            outbox, http=http, signer=LocalSigner.generate(kid="s"), concurrency=0
        )


# -- PROTO-14: Location and Ask (dev.ucp.common) ---------------------------------------------

COMMON_CAPS = {
    "dev.ucp.common.location.search": [{"version": "2026-08-25"}],
    "dev.ucp.common.location.lookup": [{"version": "2026-08-25"}],
    "dev.ucp.common.ask": [{"version": "2026-08-25"}],
}
STORE = {"id": "loc_1", "name": "Downtown"}


def _common_app(agent: FakeAgentIdentity, *, declare: bool = True):
    doc = agent.profile_document()
    if declare:
        doc["ucp"]["capabilities"].update(COMMON_CAPS)
    seen: list[RequestContext] = []
    app = MerchantApp(
        base_url=BASE,
        profile_fetcher=StaticProfileFetcher({agent.profile_url: doc}),
        idempotency=FakeIdempotencyStore(),
    )

    @app.search_locations
    async def search(request: dict, ctx: RequestContext) -> dict:
        seen.append(ctx)
        return {"locations": [STORE]}

    @app.lookup_locations
    async def lookup(request: dict, ctx: RequestContext) -> dict:
        seen.append(ctx)
        hits = [i for i in request["ids"] if i == STORE["id"]]
        return {"locations": [{**STORE, "inputs": [{"id": i} for i in hits]}] if hits else []}

    @app.ask_business
    async def ask(request: dict, ctx: RequestContext) -> dict:
        seen.append(ctx)
        return {"answer": {"plain": f"Yes: {request['query']}"}}

    return app, seen


async def _call(app, agent, operation: str, body: dict):
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as http:
        return await RESTTransport(http, signer=agent.key, max_retries=0).invoke(
            endpoint=f"{BASE}/ucp",
            operation=operation,
            payload={"location" if "location" in operation else "ask": body},
            agent_profile_url=agent.profile_url,
        )


async def test_location_and_ask_are_read_only_common_capabilities():
    from pydantic import TypeAdapter
    from ucp_sdk.models import schemas as official

    agent = FakeAgentIdentity.create()
    app, seen = _common_app(agent)
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=BASE) as http:
        profile = (await http.get("/.well-known/ucp")).json()
    TypeAdapter(official.ProfileBusinessSchema).validate_python(profile)
    caps = profile["ucp"]["capabilities"]
    assert caps["dev.ucp.common.location.search"][0]["schema"] == (
        "https://ucp.dev/2026-08-25/schemas/common/location_search.json"
    )
    assert caps["dev.ucp.common.ask"][0]["schema"] == (
        "https://ucp.dev/2026-08-25/schemas/common/ask.json"
    )
    common = profile["ucp"]["services"]["dev.ucp.common"]
    assert {s["schema"].rsplit("/", 1)[1] for s in common} == {
        "rest.openapi.json",
        "mcp.openrpc.json",
    }

    found = await _call(app, agent, "search_locations", {"query": "near me"})
    TypeAdapter(official.LocationSearchResponse).validate_python(found)
    assert found["ucp"]["capabilities"] == {
        "dev.ucp.common.location.search": [{"version": "2026-08-25"}]
    }
    looked = await _call(app, agent, "lookup_locations", {"ids": ["loc_1"]})
    TypeAdapter(official.LocationLookupResponse).validate_python(looked)
    answer = await _call(app, agent, "ask_business", {"query": "Open on Sunday?"})
    TypeAdapter(official.AskResponse).validate_python(answer)
    assert answer["answer"]["plain"] == "Yes: Open on Sunday?"
    assert [ctx.read_only for ctx in seen] == [True, True, True]

    for operation, body in [("ask_business", {}), ("lookup_locations", {"ids": []})]:
        with pytest.raises(UCPError) as error:
            await _call(app, agent, operation, body)
        assert error.value.http_status == 400


async def test_location_and_ask_require_negotiation():
    agent = FakeAgentIdentity.create()
    app, _ = _common_app(agent, declare=False)
    with pytest.raises(UCPError) as error:
        await _call(app, agent, "ask_business", {"query": "hi"})
    assert error.value.reason == "capability_not_negotiated"


async def test_mcp_lists_common_tools_with_official_schemas():
    agent = FakeAgentIdentity.create()
    app, _ = _common_app(agent)
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=BASE) as http:
        tools = (
            await http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        ).json()["result"]["tools"]
    by_name = {t["name"]: t for t in tools}
    assert {"search_locations", "lookup_locations", "ask_business"} <= set(by_name)
    assert "search_catalog" not in by_name  # no catalog port registered
    ask_schema = by_name["ask_business"]["inputSchema"]["properties"]["ask"]
    assert ask_schema["required"] == ["query"]
