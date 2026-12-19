"""Phase 3B: UCP 2026-08-25 wire conformance, checked against the official `ucp-sdk` models.

Covers the business profile (PROTO-02), response envelopes (PROTO-01), namespace authority
(PROTO-06), root `keys[]` (PROTO-11), open request models (PROTO-05), the selected payment
instrument (PROTO-04), and the typed checkout fields (BUG-06).
"""

from __future__ import annotations

from typing import Any

import httpx2
import pytest
from pydantic import TypeAdapter
from ucp_sdk.models import schemas as official

from ucp import MerchantApp
from ucp.core import RequestContext, UCPError
from ucp.protocol import canonical_entity_urls, namespace_authority_ok
from ucp.protocol.discovery import negotiate, parse_merchant_profile
from ucp.protocol.operations import validate_patch
from ucp.protocol.policy import AllowlistHostPolicy
from ucp.protocol.versions import parse_checkout
from ucp.server import PipelineConfig, RequestPipeline, Shop
from ucp.server.checkout_flow import selected_instrument
from ucp.testing import (
    FakeAgentIdentity,
    FakeCartPort,
    FakeCatalogPort,
    FakeCheckoutPort,
    FakeIdempotencyStore,
    FakeOrderPort,
    FakePaymentPort,
    StaticProfileFetcher,
    create_fake_shop,
    fake_payment,
)
from ucp.transports import RESTTransport, rest

BASE = "https://shop.example"
HEADERS = {"ucp-agent": 'profile="https://agent.example/p"', "content-type": "application/json"}
LINE = [{"item": {"id": "sku-sneakers-42"}, "quantity": 1}]


def _valid(model: Any, doc: Any) -> None:
    TypeAdapter(model).validate_python(doc)


def _dev_app(**shop_kwargs: Any):
    shop = create_fake_shop(**shop_kwargs)
    pipe = RequestPipeline(
        shop, config=PipelineConfig.insecure_dev(), idempotency=FakeIdempotencyStore()
    )
    return rest.create_app(shop, pipeline=pipe, mcp_path="/mcp", public_base_url=BASE)


async def test_business_profile_matches_the_official_schema():
    """Only `version` is supported."""
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=_dev_app()), base_url=BASE
    ) as http:
        doc = (await http.get("/.well-known/ucp")).json()
    _valid(official.ProfileBusinessSchema, doc)
    ucp = doc["ucp"]
    assert ucp["payment_handlers"] == {}
    assert "supported_versions" not in ucp
    checkout = ucp["capabilities"]["dev.ucp.shopping.checkout"][0]
    assert checkout["schema"] == "https://ucp.dev/2026-08-25/schemas/shopping/checkout.json"
    assert checkout["spec"] == "https://ucp.dev/2026-08-25/specification/shopping/checkout"
    rest_binding = next(s for s in ucp["services"]["dev.ucp.shopping"] if s["transport"] == "rest")
    assert rest_binding["schema"].endswith("/services/shopping/rest.openapi.json")
    for name, entries in ucp["capabilities"].items():
        assert all(namespace_authority_ok(name, e["schema"]) for e in entries)

    legacy = Shop(
        catalog=FakeCatalogPort(),
        version_profiles={"2026-04-08": f"{BASE}/.well-known/ucp/2026-04-08"},
    )
    legacy_doc = await legacy.profile_document(rest_endpoint=f"{BASE}/ucp")
    _valid(official.ProfileBusinessSchema, legacy_doc)
    assert legacy_doc["ucp"]["supported_versions"] == {
        "2026-04-08": f"{BASE}/.well-known/ucp/2026-04-08"
    }


async def test_every_response_carries_the_ucp_envelope_and_matches_official_models():
    """The envelope lists only the capability the operation belongs to."""
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=_dev_app()), base_url=BASE
    ) as http:
        search = await http.post("/ucp/catalog/search", json={"query": "sneakers"}, headers=HEADERS)
        cart = await http.post("/ucp/carts", json={"line_items": LINE}, headers=HEADERS)
        created = await http.post(
            "/ucp/checkout-sessions", json={"line_items": LINE}, headers=HEADERS
        )
        cid = created.json()["id"]
        completed = await http.post(
            f"/ucp/checkout-sessions/{cid}/complete", json={"payment": fake_payment()},
            headers=HEADERS,
        )  # fmt: skip
        missing = await http.get("/ucp/checkout-sessions/chk_missing", headers=HEADERS)

    assert (search.status_code, cart.status_code, created.status_code) == (200, 201, 201)
    _valid(official.CatalogSearchResponse, search.json())
    _valid(official.Cart, cart.json())
    _valid(official.Checkout, created.json())
    _valid(official.Checkout, completed.json())
    bare = Shop(checkout=FakeCheckoutPort(FakeCatalogPort()))
    ctx = RequestContext("https://agent.example")
    assert bare.response_ucp("dev.ucp.shopping.checkout", ctx)["payment_handlers"] == {}
    assert completed.json()["status"] == "completed"
    assert set(search.json()["ucp"]["capabilities"]) == {"dev.ucp.shopping.catalog"}
    assert set(created.json()["ucp"]["capabilities"]) == {"dev.ucp.shopping.checkout"}
    assert all(body.json()["ucp"]["version"] == "2026-08-25" for body in (search, cart, created))

    assert missing.status_code >= 400
    _valid(official.ErrorResponse, missing.json())
    assert missing.json()["ucp"] == {"version": "2026-08-25", "status": "error"}


async def test_response_envelope_uses_the_negotiated_capabilities():
    agent = FakeAgentIdentity.create()
    catalog = FakeCatalogPort()
    app = MerchantApp(
        base_url=BASE,
        profile_fetcher=StaticProfileFetcher({agent.profile_url: agent.profile_document()}),
        idempotency=FakeIdempotencyStore(),
        catalog=catalog,
        cart=FakeCartPort(catalog),
        checkout=FakeCheckoutPort(catalog),
        order=FakeOrderPort(),
        payment=FakePaymentPort(),
    )
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as http:
        transport = RESTTransport(http, signer=agent.key, max_retries=0)
        created = await transport.invoke(
            endpoint=f"{BASE}/ucp",
            operation="create_checkout",
            payload={"checkout": {"line_items": LINE}},
            agent_profile_url=agent.profile_url,
        )
    assert created["ucp"]["capabilities"] == {
        "dev.ucp.shopping.checkout": [{"version": "2026-08-25"}]
    }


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


def test_canonical_entity_urls():
    assert canonical_entity_urls("dev.ucp.common.identity_linking", "2026-08-25") == {
        "spec": "https://ucp.dev/2026-08-25/specification/common/identity-linking",
        "schema": "https://ucp.dev/2026-08-25/schemas/common/identity_linking.json",
    }
    with pytest.raises(ValueError, match="declare its schema"):
        canonical_entity_urls("com.example.loyalty", "2026-08-25")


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


def test_parsing_rejects_spoofed_entities_and_legacy_key_fields():
    """Checks, in order:

    - No schema: tolerated.
    - 2026-08-25 publishes keys only under root keys[].
    """
    policy = AllowlistHostPolicy(["shop.example"])
    key = FakeAgentIdentity.create().key.public_jwk()
    doc = _profile(
        {
            "dev.ucp.shopping.checkout": [
                {"version": "2026-08-25", "schema": "https://ucp.dev/s/checkout.json"}
            ],
            "dev.ucp.shopping.cart": [
                {"version": "2026-08-25", "schema": "https://evil.example/cart.json"}
            ],
            "dev.ucp.shopping.catalog": [{"version": "2026-08-25"}],
        },
        payment_handlers={
            "com.example.pay": [
                {"id": "ok", "version": "2026-08-25", "schema": "https://example.com/p.json"}
            ],
            "com.google.pay": [
                {"id": "spoof", "version": "2026-08-25", "schema": "https://evil.example/g.json"}
            ],
        },
        signing_keys=[key],
    )
    merchant = parse_merchant_profile(doc, merchant_host="shop.example", policy=policy)
    assert set(merchant.capabilities) == {"dev.ucp.shopping.checkout", "dev.ucp.shopping.catalog"}
    assert [h.id for h in merchant.payment_handlers] == ["ok"]
    assert merchant.signing_keys == ()

    legacy = parse_merchant_profile(
        _profile({}, version="2026-04-08", signing_keys=[key]),
        merchant_host="shop.example",
        policy=policy,
    )
    assert [k["kid"] for k in legacy.signing_keys] == [key["kid"]]
    with pytest.raises(UCPError) as error:
        parse_merchant_profile(
            _profile({}, keys=[{**key, "d": "secret"}]), merchant_host="shop.example", policy=policy
        )
    assert error.value.reason == "profile_malformed"


def test_negotiation_ignores_spoofed_platform_entries():
    business = {"dev.ucp.shopping.checkout": [{"version": "2026-08-25"}]}
    spoofed = {
        "dev.ucp.shopping.checkout": [
            {"version": "2026-08-25", "schema": "https://evil.example/checkout.json"}
        ]
    }
    assert negotiate(business, spoofed) == {}
    assert set(negotiate(business, {"dev.ucp.shopping.checkout": [{"version": "2026-08-25"}]}))


def test_request_models_are_open_but_server_fields_stay_owned():
    body = {"line_items": LINE, "discounts": {"codes": ["SAVE"]}, "com.example.gift": {"x": 1}}
    assert validate_patch("create_checkout", {"checkout": body}) == body
    assert validate_patch("update_checkout", {"checkout": {"buyer": {}}}) == {"buyer": {}}
    for bad, message in [
        ({"line_items": LINE, "totals": []}, "server-owned"),
        ({"line_items": LINE, "_user_jwk": {}}, "server-owned"),
        ({"line_items": [{**LINE[0], "item": {"id": "a", "price": 1}}]}, "server-owned"),
        ({"line_items": LINE, "version": True}, "server-owned"),
        ({"line_items": [{"item": {"id": "a"}, "quantity": 0}]}, "Invalid 'line_items'"),
        ({"line_items": [{"item": {"id": "a"}, "quantity": "1"}]}, "Invalid 'line_items'"),
    ]:
        with pytest.raises(UCPError, match=message):
            validate_patch("create_checkout", {"checkout": bad})
    with pytest.raises(UCPError, match="Invalid 'payment'"):
        validate_patch("complete_checkout", {"checkout": {"payment": {"token": "t"}}})
    with pytest.raises(UCPError, match="must be an object"):
        validate_patch("create_checkout", {"checkout": ["x"]})


def test_selected_instrument():
    one = fake_payment("a")["instruments"][0]
    other = {**fake_payment("b")["instruments"][0], "selected": False}
    assert selected_instrument({"instruments": [other, one]}) is one
    assert selected_instrument({"instruments": [{**one, "selected": False}]})["id"] == "pi_a"
    for bad in [None, {}, {"instruments": []}, {"instruments": [one, {**other, "selected": True}]}]:
        with pytest.raises(UCPError):
            selected_instrument(bad)


def test_extensions_must_declare_an_authoritative_schema():
    class Ext:
        name = "com.example.gift"
        extends = "dev.ucp.shopping.checkout"
        field = "gift"

        def validate(self, signer):
            return None

    with pytest.raises(ValueError, match="must declare a `schema`"):
        Shop(checkout=FakeCheckoutPort(FakeCatalogPort()), extensions=[Ext()])  # ty: ignore[invalid-argument-type]
    Ext.schema = "https://evil.example/gift.json"  # ty: ignore[missing-attribute]
    with pytest.raises(ValueError, match="served from its namespace"):
        Shop(checkout=FakeCheckoutPort(FakeCatalogPort()), extensions=[Ext()])  # ty: ignore[invalid-argument-type]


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
