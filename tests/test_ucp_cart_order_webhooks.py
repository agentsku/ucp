import json
from typing import Any

import httpx2
import pytest

from ucp.client import UCPClient
from ucp.jose import LocalSigner
from ucp.protocol import (
    AgentProfile,
    AllowlistHostPolicy,
    SignatureError,
    UCPError,
    parse_merchant_profile,
    sign_order_webhook,
    verify_order_webhook,
)
from ucp.protocol.signatures import sign_request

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


async def test_order_webhook_rfc9421_signing_and_verification() -> None:
    """Checks, in order:

    - Tampering with Webhook-Timestamp breaks the signature.
    - Signature omitting webhook-timestamp fails coverage check.
    - Envelope form and Webhook-Id fallback for event_id.
    """
    merchant_key = LocalSigner.generate(kid="merchant-wh-1")
    rogue_key = LocalSigner.generate(kid="merchant-wh-1")
    policy = AllowlistHostPolicy(["shop.example"])
    profile = parse_merchant_profile(
        _profile_with_cart_order(transport="mcp", key=merchant_key.public_jwk()),
        merchant_host="shop.example",
        policy=policy,
    )
    keys = profile.signing_keys
    assert len(keys) == 1

    body = json.dumps(
        {**_spec_order(), "event_id": "evt-1", "created_time": "2026-12-12T12:00:00Z"}
    ).encode()
    headers = await sign_order_webhook(
        url=WEBHOOK_URL, body=body, signer=merchant_key, webhook_id="wh-1", timestamp=1_800_000_000
    )
    assert headers["Signature-Input"].startswith('sig1=("@method" "@authority" "@path"')
    assert headers["Content-Digest"].startswith("sha-256=:")

    def verify(h: dict, b: bytes = body, **kw: Any):
        return verify_order_webhook(
            url=WEBHOOK_URL,
            headers=h,
            body=b,
            signing_keys=keys,
            merchant_host="shop.example",
            now=1_800_000_010,
            **kw,
        )

    event = verify(headers)
    assert event.event_id == "evt-1"
    assert event.issued_at == "2026-12-12T12:00:00Z"
    assert event.order.id == "ord-1"
    assert event.order.fulfillment_events[0].carrier == "UPS"

    with pytest.raises(SignatureError) as exc_info:
        verify({**headers, "Webhook-Timestamp": "1800000005"})
    assert exc_info.value.reason == "signature_invalid"

    partial_headers = {
        "Content-Type": "application/json",
        "Webhook-Id": "wh-1",
        "Webhook-Timestamp": "1800000000",
    }
    partial_headers |= await sign_request(
        method="POST",
        url=WEBHOOK_URL,
        headers=partial_headers,
        body=body,
        signer=merchant_key,
        created=1800000000,
        components=("@method", "@authority", "@path", "content-digest", "content-type"),
    )
    with pytest.raises(SignatureError) as exc_info:
        verify(partial_headers)
    assert exc_info.value.reason == "coverage_insufficient"

    env_body = json.dumps({"order": {**_spec_order(), "id": "ord-2"}}).encode()
    env_headers = await sign_order_webhook(
        url=WEBHOOK_URL,
        body=env_body,
        signer=merchant_key,
        webhook_id="wh-2",
        timestamp=1_800_000_000,
        agent_profile_url="https://shop.example/.well-known/ucp",
    )
    env_event = verify(env_headers, env_body)
    assert env_event.event_id == "wh-2"
    assert env_event.order.id == "ord-2"
    assert env_event.issued_at is not None and env_event.issued_at.startswith("2027-01-15")

    with pytest.raises(UCPError, match="Webhook-Id"):
        verify({k: v for k, v in headers.items() if k != "Webhook-Id"})
    with pytest.raises(UCPError, match="outside the allowed window"):
        verify(headers, max_skew_seconds=5)
    assert verify(headers, max_skew_seconds=None).event_id == "evt-1"

    with pytest.raises(SignatureError) as exc_info:
        verify(headers, body + b" ")
    assert exc_info.value.reason == "digest_mismatch"

    tampered = {**headers, "Content-Digest": "sha-256=:AAAA:", "Signature": headers["Signature"]}
    with pytest.raises(SignatureError, match="Content-Digest"):
        verify(tampered)

    with pytest.raises(SignatureError) as exc_info:
        verify_order_webhook(
            url=WEBHOOK_URL, headers=headers, body=body, signing_keys=[], merchant_host="shop.example",
            now=1_800_000_010,
        )  # fmt: skip
    assert exc_info.value.reason == "key_not_found"

    rogue = await sign_order_webhook(
        url=WEBHOOK_URL, body=body, signer=rogue_key, webhook_id="wh-1", timestamp=1_800_000_000
    )
    with pytest.raises(SignatureError) as exc_info:
        verify(rogue)
    assert exc_info.value.reason == "signature_invalid"

    with pytest.raises(SignatureError) as exc_info:
        verify_order_webhook(
            url="https://other.example/webhooks/ucp", headers=headers, body=body,
            signing_keys=keys, merchant_host="shop.example", now=1_800_000_010,
        )  # fmt: skip
    assert exc_info.value.reason == "signature_invalid"

    for bad_body, match in (
        (b"not-json", "not valid JSON"),
        (b"[1]", "JSON order object"),
        (b"{}", "missing 'id'"),
    ):
        bad_headers = await sign_order_webhook(
            url=WEBHOOK_URL,
            body=bad_body,
            signer=merchant_key,
            webhook_id="x",
            timestamp=1_800_000_000,
        )
        with pytest.raises(UCPError, match=match):
            verify(bad_headers, bad_body)
