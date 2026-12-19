"""The client end to end against `StubStore`, which answers the way live stores (Shopify) do."""

from typing import Any

import httpx2
import pytest

from ucp.client import payment_idempotency_key
from ucp.core import UCPError
from ucp.protocol import parse_catalog_item, parse_messages
from ucp.testing import DEFAULT_PRODUCTS, StubStore
from ucp.transports import MCPTransport

PROFILE = "https://agent.example/.well-known/ucp"


def line(sku: str, quantity: int = 1) -> dict[str, Any]:
    return {"item": {"id": sku}, "quantity": quantity}


async def test_discovery_negotiates_what_the_store_offers() -> None:
    store = StubStore(carts=True, ask=lambda request: {"answer": {"plain": "yes"}})
    async with store.client() as client:
        session = await client.connect(f"https://{store.host}/any/page")
        assert session.transport == "mcp"
        assert session.supports("dev.ucp.shopping.cart")
        assert not session.supports("dev.ucp.common.ask")

    plain = StubStore()
    async with plain.client() as client:
        session = await client.connect(plain.host)
        assert not session.supports("dev.ucp.shopping.cart")
        assert session.supports("dev.ucp.shopping.checkout")


async def test_sparse_store_products_parse() -> None:
    returns = {"type": "dev.ucp.shopping.policy.return", "description": {"plain": "Final sale."}}
    store = StubStore(policies=[returns])
    async with store.client() as client:
        session = await client.connect(store.host)
        found = await session.catalog.search("sneakers")
    [item] = found.data
    assert (item.title, item.brand, item.handle) == (
        "White Sneakers",
        "Scoutelle",
        "white-sneakers",
    )
    [variant] = item.variants
    assert (variant.sku_id, variant.price.amount_minor, variant.in_stock) == (
        "sku-sneakers-42",
        8900,
        True,
    )
    assert [p.description for p in found.policies] == ["Final sale."]
    assert store.requests[0] == (
        "search_catalog",
        {"catalog": {"query": "sneakers", "pagination": {"limit": 20}}},
    )


async def test_lookup_reports_unknown_ids_as_not_found_messages() -> None:
    store = StubStore()
    async with store.client() as client:
        session = await client.connect(store.host)
        looked = await session.catalog.lookup(["prod-jacket", "gone"])
        product = await session.catalog.product("prod-jacket")
    assert [i.item_id for i in looked.data] == ["prod-jacket"]
    assert [(m.code, m.severity) for m in looked.messages] == [("not_found", "info")]
    assert product.data is not None and product.data.title == "Rain Jacket"


async def test_json_rpc_errors_on_http_errors_keep_their_code_and_reason() -> None:
    store = StubStore()
    async with store.client() as client:
        session = await client.connect(store.host)
        with pytest.raises(UCPError) as missing:
            await session.catalog.product("gone")
    assert (missing.value.code, missing.value.reason) == (-32004, "not_found")
    assert "Product gone not found" in str(missing.value)

    unreachable = StubStore(agent_profile_reachable=False)
    async with unreachable.client() as client:
        session = await client.connect(unreachable.host)
        with pytest.raises(UCPError) as refused:
            await session.catalog.search("x")
    assert (refused.value.code, refused.value.reason) == (-32001, "profile_unreachable")


async def test_an_http_error_without_json_rpc_keeps_the_status() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(500, text="down")

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as http:
        with pytest.raises(UCPError) as failed:
            await MCPTransport(http, max_retries=0).invoke(
                endpoint="https://shop.example/mcp",
                operation="search_catalog",
                payload={},
                agent_profile_url=PROFILE,
            )
    assert failed.value.code == 500 and failed.value.reason is None


async def test_an_unknown_tool_is_a_json_rpc_error() -> None:
    store = StubStore()
    async with store.client() as client:
        session = await client.connect(store.host)
        with pytest.raises(UCPError) as unknown:
            await session.call_tool("no_such_tool", {})
        raw = await session.call_tool("search_catalog", {"catalog": {"query": "jacket"}})
    assert unknown.value.code == -32601
    assert [p["id"] for p in raw["products"]] == ["prod-jacket"]


async def test_carts_are_created_changed_and_closed() -> None:
    store = StubStore(carts=True)
    async with store.client() as client:
        session = await client.connect(store.host)
        cart = (await session.carts.create(line_items=[line("sku-sneakers-42", 2)])).data
        assert cart.continue_url == f"https://{store.host}/cart/{cart.id}"
        assert cart.total is not None and cart.total.amount_minor == 17800
        updated = (
            await session.carts.update(
                cart.id, line_items=[line("sku-sneakers-42"), line("sku-jacket-m")]
            )
        ).data
        assert [(i.sku_id, i.quantity) for i in updated.line_items] == [
            ("sku-sneakers-42", 1),
            ("sku-jacket-m", 1),
        ]
        unchanged = (await session.carts.update(cart.id)).data
        assert len(unchanged.line_items) == 2
        closed = (await session.carts.cancel(cart.id)).data
        assert closed.status == "canceled"
        assert (await session.carts.get(cart.id)).data.status == "canceled"
        with pytest.raises(UCPError) as closed_update:
            await session.carts.update(cart.id, line_items=[line("sku-jacket-m")])
        assert closed_update.value.code == -32602
        with pytest.raises(UCPError):
            await session.carts.create(line_items=[line("sku-unknown")])
        with pytest.raises(UCPError):
            await session.carts.create(line_items=[line("sku-jacket-m", 0)])


async def test_checkouts_hand_off_and_pay_once() -> None:
    store = StubStore(handoff=True)
    async with store.client() as client:
        session = await client.connect(store.host)
        empty = (await session.checkouts.create(line_items=[])).data
        assert empty.status == "incomplete"
        with pytest.raises(UCPError) as not_ready:
            await session.checkouts.pay(empty.id, payment={"instruments": []})
        assert not_ready.value.reason == "checkout_not_ready"

        checkout = (
            await session.checkouts.create(
                line_items=[line("sku-jacket-m")], buyer={"email": "a@b.c"}
            )
        ).data
        assert checkout.continue_url == f"https://{store.host}/checkout/{checkout.id}"
        updated = (
            await session.checkouts.update(
                checkout.id, buyer={"first_name": "Ana"}, fulfillment={"methods": []}, version=1
            )
        ).data
        assert updated.version == 2
        relined = (
            await session.checkouts.update(checkout.id, line_items=[line("sku-sneakers-42", 2)])
        ).data
        assert relined.total is not None and relined.total.amount_minor == 17800

        with pytest.raises(UCPError):
            await session.checkouts.complete(checkout.id, payment={})
        paid = (await session.checkouts.pay(relined, payment={"instruments": [{"id": "i1"}]})).data
        assert paid.status == "completed"
        assert payment_idempotency_key(relined) == payment_idempotency_key(relined)

        order_id = (await session.call_tool("get_checkout", {"id": checkout.id}))["checkout"][
            "order"
        ]["id"]
        order = (await session.orders.get(order_id)).data
        assert order.id == order_id
        with pytest.raises(UCPError):
            await session.checkouts.cancel(checkout.id)
        with pytest.raises(UCPError):
            await session.orders.get("order_missing")

        other = (await session.checkouts.create(line_items=[line("sku-jacket-m")])).data
        canceled = (await session.checkouts.cancel(other.id)).data
        assert canceled.status == "canceled"


async def test_ask_needs_the_capability() -> None:
    def desk(request: dict[str, Any]) -> dict[str, Any]:
        return {"answer": {"plain": f"About {request['query']}: yes"}}

    store = StubStore(ask=desk)
    async with store.client() as client:
        agent_profile = client.agent
        session = await client.connect(store.host)
        with pytest.raises(UCPError, match="did not negotiate"):
            await session.business.ask("Do you ship?")
        with pytest.raises(UCPError, match="did not negotiate"):
            await session.locations.search(query="Tbilisi")

    from ucp.protocol import AgentProfile

    asking = AgentProfile(
        profile_url=agent_profile.profile_url,
        supported_capabilities=agent_profile.supported_capabilities | {"dev.ucp.common.ask"},
    )
    async with store.client(agent=asking) as client:
        session = await client.connect(store.host)
        answer = await session.business.ask("Do you ship?", context={"language": "ka"})
    assert answer.data["answer"]["plain"] == "About Do you ship?: yes"
    assert store.requests[-1] == (
        "ask_business",
        {"ask": {"query": "Do you ship?", "context": {"language": "ka"}}},
    )


async def test_the_stub_serves_only_its_profile_and_endpoint() -> None:
    store = StubStore()
    async with httpx2.AsyncClient(transport=store.transport()) as http:
        assert (await http.get("https://shop.example/elsewhere")).status_code == 404
        assert (await http.get("https://shop.example/.well-known/ucp")).status_code == 200


def product(**overrides: Any) -> dict[str, Any]:
    return {**DEFAULT_PRODUCTS[0], **overrides}


def variant(**overrides: Any) -> dict[str, Any]:
    return {
        "id": "v1",
        "price": {"amount": 5000, "currency": "USD"},
        "availability": {"available": True},
        **overrides,
    }


def test_store_quirks_parse_instead_of_dropping_the_product() -> None:
    item = parse_catalog_item(
        product(
            id=None,
            title=None,
            price_range={"min": {"amount": True, "currency": "USD"}},
            gift_card=True,
            variants=[
                variant(list_price={"amount": True, "currency": "USD"}),
                variant(id="v2", list_price={"amount": 9000, "currency": "XYZ"}, availability=None),
                variant(id="v3", requires={"shipping": False, "selling_plan": True}),
                variant(id="v4", list_price={"amount": 7000, "currency": "USD"}),
                variant(id="", price={"amount": 1, "currency": "USD"}),
                variant(id="v5", price={"amount": -1, "currency": "USD"}),
                variant(id="v6", price={"amount": 100, "currency": 5}),
                "not a variant",
            ],
        ),
        merchant_host="shop.example",
    )
    assert item is not None
    assert item.item_id == "white-sneakers" and item.title == "" and item.gift_card
    by_id = {v.sku_id: v for v in item.variants}
    assert list(by_id) == ["v1", "v2", "v3", "v4"]
    assert by_id["v1"].compare_at is None and by_id["v1"].in_stock
    assert by_id["v2"].compare_at is None and not by_id["v2"].in_stock
    assert not by_id["v3"].requires_shipping and by_id["v3"].requires_selling_plan
    assert by_id["v4"].compare_at is not None and by_id["v4"].compare_at.amount_minor == 7000
    assert by_id["v1"].requires_shipping and not by_id["v1"].requires_selling_plan


def test_products_without_a_priced_variant_are_dropped() -> None:
    assert parse_catalog_item(product(variants="none"), merchant_host="s") is None
    assert parse_catalog_item(product(variants=[variant(price=None)]), merchant_host="s") is None
    assert parse_catalog_item(product(variants=[variant(requires="x")]), merchant_host="s")
    assert parse_catalog_item(product(url="not a url"), merchant_host="s") is None


def test_messages_without_a_type_are_kept_as_info() -> None:
    messages = parse_messages(
        [
            {"code": "not_found", "content": "Product x not found"},
            {"code": "not_found", "content": "  "},
            {"content": "no code"},
            "noise",
        ]
    )
    assert [(m.code, m.severity, m.message) for m in messages] == [
        ("not_found", "info", "Product x not found")
    ]
