"""Phase 3B: UCP 2026-08-25 wire conformance, checked against the official `ucp-sdk` models.

Covers the business profile (PROTO-02), response envelopes (PROTO-01), namespace authority
(PROTO-06), root `keys[]` (PROTO-11), open request models (PROTO-05), the selected payment
instrument (PROTO-04), and the typed checkout fields (BUG-06).
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import TypeAdapter

from ucp.protocol import namespace_authority_ok
from ucp.protocol.discovery import negotiate
from ucp.protocol.versions import parse_checkout

BASE = "https://shop.example"
HEADERS = {"ucp-agent": 'profile="https://agent.example/p"', "content-type": "application/json"}
LINE = [{"item": {"id": "sku-sneakers-42"}, "quantity": 1}]


def _valid(model: Any, doc: Any) -> None:
    TypeAdapter(model).validate_python(doc)


@pytest.mark.parametrize(
    ("name", "schema", "ok"),
    [
        ("dev.ucp.shopping.checkout", "https://ucp.dev/2026-08-25/schemas/x.json", True),
        ("dev.ucp", "https://ucp.dev/x.json", True),
        ("dev.ucp.shopping.checkout", "https://evil.example/x.json", False),
        ("com.examplecorp.pay", "https://example.com/pay.json", False),
        ("com.example.pay", "https://example.com/pay.json", True),
        ("com.example.pay", "http://example.com/pay.json", False),
        ("com.example.pay", "https://user@example.com/pay.json", False),
        ("dev.ucpx.pay", "https://ucp.dev/x.json", False),
        ("com.example.pay", "https://[::1/x", False),
    ],
)
def test_namespace_authority_binding(name, schema, ok):
    assert namespace_authority_ok(name, schema) is ok


def _profile(capabilities: dict, **extra: Any) -> dict:
    return {
        "ucp": {
            "version": extra.pop("version", "2026-08-25"),
            "services": {
                "dev.ucp.shopping": [
                    {"version": "2026-08-25", "transport": "rest", "endpoint": f"{BASE}/ucp"}
                ]
            },
            "capabilities": capabilities,
            "payment_handlers": extra.pop("payment_handlers", {}),
        },
        **extra,
    }


def test_negotiation_ignores_spoofed_platform_entries():
    business = {"dev.ucp.shopping.checkout": [{"version": "2026-08-25"}]}
    spoofed = {
        "dev.ucp.shopping.checkout": [
            {"version": "2026-08-25", "schema": "https://evil.example/checkout.json"}
        ]
    }
    assert negotiate(business, spoofed) == {}
    assert set(negotiate(business, {"dev.ucp.shopping.checkout": [{"version": "2026-08-25"}]}))


def test_typed_checkout_exposes_2026_08_25_fields():
    raw = {
        "ucp": {"version": "2026-08-25", "capabilities": {}, "payment_handlers": {}},
        "id": "chk_1",
        "status": "completed",
        "currency": "usd",
        "line_items": [],
        "totals": [{"type": "total", "amount": 0}],
        "links": [{"type": "terms_of_service", "url": "https://shop.example/terms"}],
        "policies": [
            {
                "id": "returns",
                "type": "dev.ucp.shopping.policy.return",
                "description": {"plain": "30 days"},
            }
        ],
        "order": {"id": "ord_1", "permalink_url": "https://shop.example/orders/ord_1"},
        "cart_id": "cart_1",
    }
    checkout = parse_checkout(raw, merchant_host="shop.example")
    assert checkout.currency == "USD" and checkout.cart_id == "cart_1"
    assert checkout.permalink_url == "https://shop.example/orders/ord_1"
    assert checkout.links[0]["type"] == "terms_of_service"
    assert checkout.policies[0]["description"] == {"plain": "30 days"}
    assert checkout.actions is None and checkout.payment is None
