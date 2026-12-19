import json

import httpx2
import pytest

from ucp.client import UCPClient
from ucp.core import Page, UCPPolicy
from ucp.protocol import AgentProfile, AllowlistHostPolicy, UCPError
from ucp.testing import fake_payment
from ucp.transports import MCPTransport, RESTTransport

DISCOUNT = "dev.ucp.shopping.discount"


def _spec_checkout(status: str = "incomplete") -> dict:
    return {
        "ucp": {"version": "2026-08-25", "payment_handlers": {}},
        "id": "chk-1",
        "status": status,
        "currency": "USD",
        "links": [],
        "line_items": [
            {
                "id": "li-1",
                "item": {"id": "sku-42", "title": "Runner Pro", "price": 7950},
                "quantity": 1,
                "totals": [{"type": "total", "amount": 7950}],
            }
        ],
        "totals": [{"type": "total", "amount": 7950}],
    }


def _spec_product(item_id: str = "item-1", title: str = "Runner Pro") -> dict:
    return {
        "id": item_id,
        "title": title,
        "description": {"plain": title},
        "price_range": {
            "min": {"amount": 7950, "currency": "USD"},
            "max": {"amount": 7950, "currency": "USD"},
        },
        "variants": [
            {
                "id": "sku-42",
                "title": "Size 10",
                "description": {"plain": "Size 10"},
                "price": {"amount": 7950, "currency": "USD"},
                "options": [{"name": "Size", "label": "10"}],
            }
        ],
    }


def _mcp_control_response(body: dict) -> httpx2.Response:
    if body["method"] == "tools/list":
        return httpx2.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "resultType": "complete",
                    "tools": [],
                    "cacheScope": "private",
                    "ttlMs": 0,
                },
            },
        )
    assert body["method"] == "server/discover"
    return httpx2.Response(
        200,
        json={
            "jsonrpc": "2.0",
            "id": body["id"],
            "result": {
                "capabilities": {"tools": {}},
                "supportedVersions": ["2026-07-28"],
                "resultType": "complete",
                "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "test", "version": "1"}},
            },
        },
    )


def _merchant_profile_json(*, transport: str = "mcp", with_extension: bool = True) -> dict:
    caps = {
        "dev.ucp.shopping.catalog": [{"version": "2026-08-25"}],
        "dev.ucp.shopping.checkout": [{"version": "2026-08-25"}],
    }
    if with_extension:
        caps[DISCOUNT] = [{"version": "2026-08-25", "extends": "dev.ucp.shopping.checkout"}]
    service = (
        {"version": "2026-08-25", "transport": "mcp", "endpoint": "https://shop.example/ucp/mcp"}
        if transport == "mcp"
        else {"version": "2026-08-25", "transport": "rest", "endpoint": "https://shop.example/ucp"}
    )
    return {
        "ucp": {
            "version": "2026-08-25",
            "services": {"dev.ucp.shopping": [service]},
            "capabilities": caps,
        }
    }


async def test_negotiate_search_lookup_and_checkout_over_mcp() -> None:
    """Agent did not declare it."""
    calls: list[str] = []
    arguments: dict[str, list[dict]] = {}

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/.well-known/ucp":
            return httpx2.Response(200, json=_merchant_profile_json(transport="mcp"))
        body = json.loads(request.content)
        if body["method"] != "tools/call":
            return _mcp_control_response(body)
        op = body["params"]["name"]
        calls.append(op)
        arguments.setdefault(op, []).append(body["params"]["arguments"])
        assert request.headers["Request-Id"]
        if op == "search_catalog":
            payload = {
                "products": [_spec_product()],
                "messages": [{"type": "info", "content": "Live inventory"}],
            }
        elif op == "get_product":
            payload = {"product": _spec_product()}
        elif op == "create_checkout":
            payload = _spec_checkout("incomplete")
        elif op == "get_checkout":
            payload = _spec_checkout("ready_for_complete")
        elif op == "cancel_checkout":
            payload = _spec_checkout("canceled")
        else:
            payload = _spec_checkout("completed")
        return httpx2.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "resultType": "complete",
                    "content": [{"type": "text", "text": json.dumps(payload)}],
                },
            },
        )

    policy = AllowlistHostPolicy(["shop.example"])
    agent = AgentProfile(profile_url="https://agent.example/.well-known/ucp")
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as http:
        client = UCPClient(
            agent_profile_url=agent.profile_url, policy=policy, agent=agent, http=http
        )
        session = (await client.connect("shop.example")).negotiated
        assert session.supports(DISCOUNT) is False
        assert session.supports("dev.ucp.shopping.checkout") is True
        await client.profile("shop.example")
        await client.profile("shop.example", force_refresh=True)

        res = await (await client.connect("shop.example")).catalog.search("runner")
        assert len(res.data) == 1
        assert res.data[0].variants[0].price.amount_minor == 7950
        assert res.messages[0].message == "Live inventory"

        looked_up = await (await client.connect("shop.example")).catalog.product("item-1")
        assert looked_up.data is not None
        assert looked_up.data.item_id == "item-1"

        created = await (await client.connect("shop.example")).checkouts.create(
            line_items=[{"sku_id": "sku-42", "quantity": 1}],
            buyer={"email": "a@example.com"},
        )
        assert created.data.id == "chk-1"
        await (await client.connect("shop.example")).checkouts.create(
            line_items=[{"sku_id": "sku-42", "quantity": 1}]
        )

        fetched = await (await client.connect("shop.example")).checkouts.get("chk-1")
        assert fetched.data.status == "ready_for_complete"

        completed = await (await client.connect("shop.example")).checkouts.complete(
            "chk-1",
            payment=fake_payment("tok"),
            extension_fields={"discounts": {"codes": ["WELCOME"]}},
        )
        assert completed.data.status == "completed"
        await (await client.connect("shop.example")).checkouts.complete(
            "chk-1", payment=fake_payment("tok")
        )

        canceled = await (await client.connect("shop.example")).checkouts.cancel("chk-1")
        assert canceled.data.status == "canceled"

    search_args = arguments["search_catalog"][0]
    assert search_args["catalog"] == {"query": "runner", "pagination": {"limit": 20}}
    assert search_args["meta"]["ucp-agent"] == {"profile": "https://agent.example/.well-known/ucp"}
    assert arguments["get_product"][0]["catalog"] == {"id": "item-1"}
    assert arguments["create_checkout"][0]["checkout"]["buyer"] == {"email": "a@example.com"}
    complete_args = arguments["complete_checkout"][0]
    assert complete_args["id"] == "chk-1"
    assert complete_args["checkout"] == {
        "payment": fake_payment("tok"),
        "discounts": {"codes": ["WELCOME"]},
    }
    assert complete_args["meta"]["idempotency-key"]
    assert calls == [
        "search_catalog",
        "get_product",
        "create_checkout",
        "create_checkout",
        "get_checkout",
        "complete_checkout",
        "complete_checkout",
        "cancel_checkout",
    ]


async def test_discover_profile_ttl_expires_and_refetches() -> None:
    discovery_hits = 0
    now = 100.0

    def handler(_request: httpx2.Request) -> httpx2.Response:
        nonlocal discovery_hits
        discovery_hits += 1
        return httpx2.Response(200, json=_merchant_profile_json(transport="mcp"))

    policy = AllowlistHostPolicy(["shop.example"])
    agent = AgentProfile(profile_url="https://agent.example/.well-known/ucp")
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as http:
        client = UCPClient(
            agent_profile_url=agent.profile_url,
            policy=policy,
            agent=agent,
            profile_ttl_seconds=60.0,
            clock=lambda: now,
            http=http,
        )
        await client.profile("shop.example")
        now = 159.0
        await client.profile("shop.example")
        assert discovery_hits == 1

        now = 160.0
        await client.profile("shop.example")
        assert discovery_hits == 2


async def test_update_checkout_over_rest_respects_unset_sentinel() -> None:
    seen_payloads: list[dict] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/.well-known/ucp":
            return httpx2.Response(200, json=_merchant_profile_json(transport="rest"))
        if request.url.path == "/ucp/catalog/search":
            assert request.method == "POST"
            assert json.loads(request.content) == {"query": "shoe", "pagination": {"limit": 20}}
            return httpx2.Response(
                200,
                json={
                    "products": [_spec_product("p1", "Shoe")],
                    "pagination": {"cursor": "c2", "has_next_page": True, "total_count": 41},
                    "policies": [
                        {
                            "type": "dev.ucp.shopping.policy.return",
                            "description": {"plain": "Final sale: no returns."},
                            "url": "https://shop.example/returns",
                        }
                    ],
                },
            )
        assert request.method == "PUT"
        assert request.headers["Idempotency-Key"]
        seen_payloads.append(json.loads(request.content))
        return httpx2.Response(200, json=_spec_checkout("ready_for_complete"))

    policy = AllowlistHostPolicy(["shop.example"])
    agent = AgentProfile(profile_url="https://agent.example/.well-known/ucp")
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as http:
        client = UCPClient(
            agent_profile_url=agent.profile_url, policy=policy, agent=agent, http=http
        )
        search = await (await client.connect("shop.example")).catalog.search("shoe")
        assert len(search.data) == 1
        assert search.page == Page(cursor="c2", has_next_page=True, total_count=41)
        assert search.policies == (
            UCPPolicy(
                type="dev.ucp.shopping.policy.return",
                description="Final sale: no returns.",
                url="https://shop.example/returns",
            ),
        )

        res = await (await client.connect("shop.example")).checkouts.update(
            "chk-1",
            line_items=[{"sku_id": "s1", "quantity": 1}],
            buyer={"email": "buyer@example.com"},
            fulfillment={"method": "standard"},
        )
        assert res.data.status == "ready_for_complete"

        await (await client.connect("shop.example")).checkouts.update(
            "chk-1", buyer={"email": "only@example.com"}
        )
        await (await client.connect("shop.example")).checkouts.update("chk-1")

    assert seen_payloads[0] == {
        "line_items": [{"sku_id": "s1", "quantity": 1}],
        "buyer": {"email": "buyer@example.com"},
        "fulfillment": {"method": "standard"},
    }
    assert seen_payloads[1] == {"buyer": {"email": "only@example.com"}}
    assert seen_payloads[2] == {}


async def test_client_discovery_failure_and_missing_transport() -> None:
    policy = AllowlistHostPolicy(["shop.example"])
    agent = AgentProfile(profile_url="https://agent.example/.well-known/ucp")

    async with (
        httpx2.AsyncClient(transport=httpx2.MockTransport(lambda _: httpx2.Response(503))) as http,
        UCPClient(
            agent_profile_url=agent.profile_url, policy=policy, agent=agent, http=http
        ) as client,
    ):
        with pytest.raises(UCPError, match="HTTP 503"):
            await client.profile("shop.example")

    async with httpx2.AsyncClient(
        transport=httpx2.MockTransport(
            lambda _: httpx2.Response(200, json=_merchant_profile_json(transport="mcp"))
        )
    ) as http:
        client = UCPClient(
            agent_profile_url=agent.profile_url,
            policy=policy,
            agent=agent,
            http=http,
            transports={},
        )
        with pytest.raises(UCPError, match="No transport implementation"):
            await (await client.connect("shop.example")).catalog.search("shoe")

    async with UCPClient(
        agent_profile_url=agent.profile_url, policy=policy, agent=agent
    ) as owned_client:
        with pytest.raises(UCPError, match="HostPolicy"):
            await owned_client.profile("evil.example")


async def test_transport_retries_on_429_and_5xx_with_retry_after() -> None:
    attempts = 0
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    def flaky_handler(_request: httpx2.Request) -> httpx2.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx2.Response(429, headers={"Retry-After": "1.5"})
        if attempts == 2:
            return httpx2.Response(503, headers={"Retry-After": "not-a-number"})
        return httpx2.Response(200, json={"id": "chk-1", "status": "open"})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(flaky_handler)) as http:
        rest = RESTTransport(http, max_retries=2, backoff_base=0.25, sleep=fake_sleep)
        data = await rest.invoke(
            endpoint="https://shop.example/ucp",
            operation="get_checkout",
            payload={"id": "chk-1"},
            agent_profile_url="https://agent.example/.well-known/ucp",
        )
    assert data == {"id": "chk-1", "status": "open"}
    assert len(sleeps) == 2 and sleeps[0] == 1.5 and 0 <= sleeps[1] <= 0.5


async def test_transport_and_discovery_error_paths() -> None:
    async def no_sleep(_: float) -> None:
        return None

    def mcp_errors(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        if body["method"] != "tools/call":
            return _mcp_control_response(body)
        op = body["params"]["name"]
        if op == "http_500":
            return httpx2.Response(500)
        if op == "mismatch":
            return httpx2.Response(200, json={"jsonrpc": "2.0", "id": "other", "result": {}})
        if op == "rpc_err":
            return httpx2.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "error": {"code": -32000, "message": "failed"},
                },
            )
        if op == "plain_text":
            return httpx2.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {
                        "resultType": "complete",
                        "content": [{"type": "text", "text": "raw"}],
                    },
                },
            )
        if op == "json_list":
            return httpx2.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {
                        "resultType": "complete",
                        "content": [{"type": "text", "text": "[1,2]"}],
                    },
                },
            )
        return httpx2.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": "scalar"})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(mcp_errors)) as http:
        mcp = MCPTransport(http, max_retries=1, sleep=no_sleep)
        with pytest.raises(UCPError, match="HTTP 500"):
            await mcp.invoke(
                endpoint="https://s/m",
                operation="http_500",
                payload={},
                agent_profile_url="https://a",
            )
        with pytest.raises(UCPError, match="mismatched"):
            await mcp.invoke(
                endpoint="https://s/m",
                operation="mismatch",
                payload={},
                agent_profile_url="https://a",
            )
        with pytest.raises(UCPError, match="JSON-RPC error"):
            await mcp.invoke(
                endpoint="https://s/m",
                operation="rpc_err",
                payload={},
                agent_profile_url="https://a",
            )
        assert await mcp.invoke(
            endpoint="https://s/m",
            operation="plain_text",
            payload={},
            agent_profile_url="https://a",
        ) == {"text": "raw"}
        assert await mcp.invoke(
            endpoint="https://s/m", operation="json_list", payload={}, agent_profile_url="https://a"
        ) == {"items": [1, 2]}
        with pytest.raises(UCPError):
            await mcp.invoke(
                endpoint="https://s/m", operation="other", payload={}, agent_profile_url="https://a"
            )

    def rest_errors(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(404)

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(rest_errors)) as http:
        rest = RESTTransport(http, max_retries=0, sleep=no_sleep)
        with pytest.raises(UCPError, match="Unsupported REST"):
            await rest.invoke(
                endpoint="https://s", operation="nope", payload={}, agent_profile_url="https://a"
            )
        with pytest.raises(UCPError, match="requires a safe 'id'"):
            await rest.invoke(
                endpoint="https://s",
                operation="get_checkout",
                payload={},
                agent_profile_url="https://a",
            )
        with pytest.raises(UCPError, match="HTTP 404"):
            await rest.invoke(
                endpoint="https://s",
                operation="get_checkout",
                payload={"id": "1"},
                agent_profile_url="https://a",
            )
