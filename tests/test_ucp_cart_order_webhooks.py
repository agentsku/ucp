import json

import httpx2

from ucp.client import UCPClient
from ucp.protocol import (
    AgentProfile,
    AllowlistHostPolicy,
)

WEBHOOK_URL = "https://agent.example/webhooks/ucp"


def _profile_with_cart_order(*, transport: str, key: dict | None = None) -> dict:
    service = (
        {"version": "2026-08-25", "transport": "mcp", "endpoint": "https://shop.example/ucp/mcp"}
        if transport == "mcp"
        else {"version": "2026-08-25", "transport": "rest", "endpoint": "https://shop.example/ucp"}
    )
    doc: dict = {
        "ucp": {
            "version": "2026-08-25",
            "services": {"dev.ucp.shopping": [service]},
            "capabilities": {
                "dev.ucp.shopping.cart": [{"version": "2026-08-25"}],
                "dev.ucp.shopping.order": [{"version": "2026-08-25"}],
            },
            "payment_handlers": {},
        }
    }
    if key is not None:
        doc["keys"] = [key]
    return doc


def _spec_order() -> dict:
    return {
        "ucp": {"version": "2026-08-25"},
        "id": "ord-1",
        "checkout_id": "chk-1",
        "permalink_url": "https://shop.example/orders/ord-1",
        "currency": "USD",
        "line_items": [
            {
                "id": "li-1",
                "item": {"id": "sku-1", "title": "Runner", "price": 8000},
                "quantity": {"total": 1, "fulfilled": 0},
                "totals": [{"type": "total", "amount": 8000}],
                "status": "processing",
            }
        ],
        "totals": [
            {"type": "subtotal", "amount": 8000},
            {"type": "fulfillment", "amount": 500},
            {"type": "total", "amount": 8500},
        ],
        "fulfillment": {
            "events": [
                {
                    "id": "ev-1",
                    "type": "in_transit",
                    "occurred_at": "2026-12-12T10:00:00Z",
                    "line_items": [{"id": "li-1", "quantity": 1}],
                    "carrier": "UPS",
                    "tracking_number": "1Z999",
                    "tracking_url": "https://ups.example/1Z999",
                    "description": "Departed facility",
                }
            ]
        },
    }


async def test_cart_and_order_lifecycle_over_rest() -> None:
    calls: list[tuple[str, str, dict | None]] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/.well-known/ucp":
            return httpx2.Response(200, json=_profile_with_cart_order(transport="rest"))
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, body))
        if request.url.path.startswith("/ucp/orders/"):
            return httpx2.Response(200, json=_spec_order())
        return httpx2.Response(
            200,
            json={
                "ucp": {"version": "2026-08-25"},
                "id": "cart-1",
                "currency": "USD",
                "expires_at": "2026-12-13T00:00:00Z",
                "continue_url": "https://shop.example/cart/cart-1",
                "line_items": [
                    {
                        "id": "li-1",
                        "item": {"id": "sku-1", "title": "Runner", "price": 8000},
                        "quantity": 1,
                        "totals": [{"type": "total", "amount": 8000}],
                    }
                ],
                "totals": [{"type": "subtotal", "amount": 8000}, {"type": "total", "amount": 8000}],
            },
        )

    policy = AllowlistHostPolicy(["shop.example"])
    agent = AgentProfile(profile_url="https://agent.example/.well-known/ucp")
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as http:
        client = UCPClient(
            agent_profile_url=agent.profile_url, policy=policy, agent=agent, http=http
        )
        line = [{"item": {"id": "sku-1"}, "quantity": 1}]
        created = await (await client.connect("shop.example")).carts.create(line_items=line)
        assert created.data.id == "cart-1"
        assert created.data.expires_at == "2026-12-13T00:00:00+00:00"
        assert created.data.continue_url == "https://shop.example/cart/cart-1"
        assert created.data.line_items[0].id == "li-1"
        assert created.data.line_items[0].sku_id == "sku-1"

        fetched = await (await client.connect("shop.example")).carts.get("cart-1")
        assert fetched.data.total is not None
        assert fetched.data.total.amount_minor == 8000

        await (await client.connect("shop.example")).carts.update("cart-1", line_items=line)
        await (await client.connect("shop.example")).carts.update("cart-1")
        await (await client.connect("shop.example")).carts.cancel("cart-1")

        order = (await (await client.connect("shop.example")).orders.get("ord-1")).data
        assert order.id == "ord-1"
        assert order.checkout_id == "chk-1"
        assert order.permalink_url == "https://shop.example/orders/ord-1"
        assert order.total is not None and order.total.amount_minor == 8500
        assert order.line_items[0].quantity == 1
        assert len(order.fulfillment_events) == 1
        assert order.fulfillment_events[0].status == "in_transit"
        assert order.fulfillment_events[0].description == "Departed facility"

    assert calls == [
        ("POST", "/ucp/carts", {"line_items": line}),
        ("GET", "/ucp/carts/cart-1", None),
        ("PUT", "/ucp/carts/cart-1", {"line_items": line}),
        ("PUT", "/ucp/carts/cart-1", {}),
        ("POST", "/ucp/carts/cart-1/cancel", {}),
        ("GET", "/ucp/orders/ord-1", None),
    ]
