"""Phase 3A: MerchantApp, the middleware chain, and request gates (SEC-07, SEC-11, SEC-23)."""

from __future__ import annotations

import json
import time
from typing import Any

import httpx2
import pytest

from ucp import MerchantApp, RequestContext
from ucp.core import UCPError
from ucp.protocol.signatures import sign_request
from ucp.server import (
    Call,
    Handler,
    PipelineConfig,
    PipelineRequest,
    PipelineResponse,
    RequestPipeline,
    compose,
)
from ucp.testing import (
    FakeAgentIdentity,
    FakeAuditStore,
    FakeCatalogPort,
    FakeCheckoutPort,
    FakeIdempotencyStore,
    StaticProfileFetcher,
    create_fake_shop,
)
from ucp.transports import RESTTransport

BASE = "https://shop.example"


class CountingFetcher(StaticProfileFetcher):
    def __init__(self, profiles: dict[str, dict[str, Any]]) -> None:
        super().__init__(profiles)
        self.calls = 0

    async def fetch(self, profile_url: str) -> dict[str, Any]:
        self.calls += 1
        return await super().fetch(profile_url)


def _decorated_app(agent: FakeAgentIdentity, **kwargs: Any) -> MerchantApp:
    catalog = FakeCatalogPort()
    app = MerchantApp(
        base_url=BASE,
        profile_fetcher=kwargs.pop(
            "profile_fetcher",
            StaticProfileFetcher({agent.profile_url: agent.profile_document()}),
        ),
        idempotency=kwargs.pop("idempotency", FakeIdempotencyStore()),
        checkout=FakeCheckoutPort(catalog),
        **kwargs,
    )
    carts: dict[str, dict[str, Any]] = {}

    @app.search_catalog
    async def search(query: dict, ctx: RequestContext) -> dict:
        return await catalog.search(query, ctx)

    @app.lookup_catalog
    async def lookup(ids: list[str], ctx: RequestContext) -> dict:
        return await catalog.lookup(ids, ctx)

    @app.get_product
    async def product(product_id: str, ctx: RequestContext) -> dict:
        return await catalog.get_product(product_id, ctx)

    @app.create_cart
    async def create_cart(data: dict, ctx: RequestContext) -> dict:
        cart = {"id": f"cart_{len(carts)}", "line_items": [], "currency": "USD", "totals": []}
        carts[cart["id"]] = cart
        return cart

    @app.get_cart
    async def get_cart(cart_id: str, ctx: RequestContext) -> dict:
        return carts[cart_id]

    @app.update_cart
    async def update_cart(cart_id: str, data: dict, ctx: RequestContext) -> dict:
        return carts[cart_id]

    @app.cancel_cart
    async def cancel_cart(cart_id: str, ctx: RequestContext) -> dict:
        return carts.pop(cart_id)

    return app


async def _invoke(app: MerchantApp, agent: FakeAgentIdentity, operation: str, payload: dict):
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as http:
        transport = RESTTransport(http, signer=agent.key, max_retries=0)
        return await transport.invoke(
            endpoint=f"{BASE}/ucp",
            operation=operation,
            payload=payload,
            agent_profile_url=agent.profile_url,
        )


async def test_decorated_merchant_app_serves_discovery_and_signed_operations():
    """Nothing registered, nothing advertised."""
    agent = FakeAgentIdentity.create()
    app = _decorated_app(agent)
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=BASE) as http:
        profile = (await http.get("/.well-known/ucp")).json()
    caps = profile["ucp"]["capabilities"]
    assert {"dev.ucp.shopping.catalog", "dev.ucp.shopping.cart", "dev.ucp.shopping.checkout"} <= (
        set(caps)
    )
    assert "dev.ucp.shopping.order" not in caps
    services = profile["ucp"]["services"]["dev.ucp.shopping"]
    assert {s["transport"] for s in services} == {"rest", "mcp"}

    found = await _invoke(app, agent, "search_catalog", {"catalog": {"query": "sneakers"}})
    assert found["products"]
    cart = await _invoke(app, agent, "create_cart", {"cart": {"line_items": []}})
    assert (await _invoke(app, agent, "get_cart", {"id": cart["id"]}))["id"] == cart["id"]
    assert app.shop.ports.cart is not None and app.pipeline is app.pipeline


async def test_merchant_app_registration_rules():
    app = MerchantApp(base_url=BASE, catalog=FakeCatalogPort())

    @app.search_catalog
    async def search(query, ctx):
        return {}

    with pytest.raises(ValueError, match="both a port and decorator"):
        _ = app.pipeline

    partial = MerchantApp(base_url=BASE)
    partial.create_cart(search)
    with pytest.raises(ValueError, match="cart handlers are incomplete"):
        _ = partial.shop
    with pytest.raises(ValueError, match="already registered"):
        partial.create_cart(search)

    orders = MerchantApp(base_url=BASE, config=PipelineConfig.insecure_dev())
    orders.get_order(search)
    orders.put_order(search)
    orders.order_permalink(lambda order_id, ctx: f"{BASE}/orders/{order_id}")
    port = orders.shop.ports.order
    assert port is not None and port.permalink("o1", None) == f"{BASE}/orders/o1"  # ty: ignore[invalid-argument-type]
    with pytest.raises(RuntimeError, match="before the app serves"):
        orders.get_cart(search)


async def test_capability_gate_rejects_unnegotiated_operations():
    agent = FakeAgentIdentity.create()
    doc = agent.profile_document()
    del doc["ucp"]["capabilities"]["dev.ucp.shopping.cart"]
    app = _decorated_app(agent, profile_fetcher=StaticProfileFetcher({agent.profile_url: doc}))
    with pytest.raises(UCPError) as error:
        await _invoke(app, agent, "create_cart", {"cart": {"line_items": []}})
    assert error.value.http_status == 403
    assert error.value.reason == "capability_not_negotiated"
    assert await _invoke(app, agent, "search_catalog", {"catalog": {"query": "x"}}) is not None


async def test_stale_or_unsigned_requests_never_trigger_a_profile_fetch():
    agent = FakeAgentIdentity.create()
    fetcher = CountingFetcher({agent.profile_url: agent.profile_document()})
    app = _decorated_app(agent, profile_fetcher=fetcher)
    url = f"{BASE}/ucp/catalog/search"
    body = b'{"query":"x"}'
    headers = {
        "content-type": "application/json",
        "ucp-agent": f'profile="{agent.profile_url}"',
    }
    stale = await sign_request(
        method="POST", url=url, headers=headers, body=body, signer=agent.key,
        created=int(time.time()) - 3600,
    )  # fmt: skip
    no_nonce = await sign_request(
        method="POST", url=url, headers=headers, body=body, signer=agent.key, nonce=None
    )
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as http:
        for extra, reason in (
            ({}, "signature_missing"),
            (stale, "signature_stale"),
            (no_nonce, "signature_invalid"),
        ):
            resp = await http.post(url, content=body, headers={**headers, **extra})
            assert resp.status_code == 401
            assert resp.json()["messages"][0]["code"] == reason
    assert fetcher.calls == 0
    await _invoke(app, agent, "search_catalog", {"catalog": {"query": "x"}})
    assert fetcher.calls == 1


async def test_mutations_fail_closed_without_an_idempotency_store():
    """Development mode without keys runs mutations without deduplication."""
    agent = FakeAgentIdentity.create()
    app = _decorated_app(agent, idempotency=None)
    with pytest.raises(UCPError) as error:
        await _invoke(app, agent, "create_cart", {"cart": {"line_items": []}})
    assert error.value.http_status == 503 and error.value.reason == "idempotency_unavailable"
    assert await _invoke(app, agent, "search_catalog", {"catalog": {"query": "x"}}) is not None
    dev = RequestPipeline(create_fake_shop(), config=PipelineConfig.insecure_dev())
    request = PipelineRequest(
        "create_cart", "POST", BASE, {"ucp-agent": 'profile="https://a.example"'}, b"{}",
        {"cart": {"line_items": []}},
    )  # fmt: skip
    assert (await dev.handle(request)).status_code == 200


async def test_custom_middleware_sees_the_negotiated_context_and_audit_records_outcomes():
    agent = FakeAgentIdentity.create()
    seen: list[RequestContext] = []

    async def deny_carts(call: Call, nxt: Handler) -> PipelineResponse:
        seen.append(call.ctx)
        if call.request.operation == "create_cart":
            raise UCPError("Carts are closed", code=403, reason="carts_closed")
        return await nxt(call)

    audit = FakeAuditStore()
    app = _decorated_app(agent, middleware=[deny_carts], audit=audit)
    await _invoke(app, agent, "search_catalog", {"catalog": {"query": "x"}})
    with pytest.raises(UCPError) as error:
        await _invoke(app, agent, "create_cart", {"cart": {"line_items": []}})
    assert error.value.reason == "carts_closed" and error.value.http_status == 403
    assert seen[0].caller_key_id == agent.key.kid
    assert "dev.ucp.shopping.catalog" in seen[0].negotiated_capabilities
    assert [(e.operation, e.outcome, e.error_code) for e in audit.entries] == [
        ("search_catalog", "ok", None),
        ("create_cart", "error", "carts_closed"),
    ]


async def test_compose_runs_middleware_in_order():
    order: list[str] = []

    def tag(name: str):
        async def middleware(call: Call, nxt: Handler) -> PipelineResponse:
            order.append(f"{name}>")
            response = await nxt(call)
            order.append(f"<{name}")
            return response

        return middleware

    async def endpoint(call: Call) -> PipelineResponse:
        order.append("endpoint")
        return PipelineResponse(200, {})

    handler = compose([tag("a"), tag("b")], endpoint)
    await handler(None)  # ty: ignore[invalid-argument-type]
    assert order == ["a>", "b>", "endpoint", "<b", "<a"]


def test_production_config_rejects_test_doubles():
    with pytest.raises(ValueError, match="persistent IdempotencyStore"):
        RequestPipeline(
            create_fake_shop(),
            config=PipelineConfig.production(),
            idempotency=FakeIdempotencyStore(),
            audit=FakeAuditStore(),
        )


@pytest.mark.parametrize(
    ("headers", "message"),
    [
        ({"mcp-method": "tools/list"}, "Mcp-Method header does not match"),
        ({"mcp-method": "tools/call", "mcp-name": "get_order"}, "Mcp-Name header does not match"),
        ({"mcp-protocol-version": "1999-01-01"}, "Unsupported MCP-Protocol-Version"),
    ],
)
async def test_mcp_rejects_routing_headers_that_disagree_with_the_body(headers, message):
    agent = FakeAgentIdentity.create()
    app = _decorated_app(agent)
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "search_catalog", "arguments": {"catalog": {"query": "x"}}},
    }
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as http:
        resp = await http.post(
            f"{BASE}/mcp",
            content=json.dumps(body),
            headers={"content-type": "application/json", **headers},
        )
    assert resp.status_code == 400
    assert resp.json()["error"]["code"] == -32600
    assert resp.json()["error"]["message"].startswith(message)
