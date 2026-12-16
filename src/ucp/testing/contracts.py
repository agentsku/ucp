"""Reusable contract test suites that any adapter implementing SDK ports must pass."""

from __future__ import annotations

from ucp.core.context import RequestContext
from ucp.core.ids import sha256_bytes
from ucp.jose import Signer, alg_for_jwk, published_jwks, verify_raw
from ucp.server.ports import (
    CatalogPort,
    CheckoutPort,
    IdempotencyStore,
)
from ucp.server.shop import Shop


def _check(condition: bool, description: str) -> None:
    if not condition:
        raise AssertionError(description)


async def assert_catalog_port_contract(catalog: CatalogPort, ctx: RequestContext) -> None:
    """Verify a `CatalogPort` implementation handles search, lookup, and get_product."""
    res = await catalog.search({"query": ""}, ctx)
    _check(isinstance(res, dict), "isinstance(res, dict)")
    products = res.get("products") or res.get("items") or []
    _check(isinstance(products, list), "isinstance(products, list)")
    if products:
        first_id = str(products[0]["id"])
        looked = await catalog.lookup([first_id], ctx)
        _check(isinstance(looked, dict), "isinstance(looked, dict)")
        single = await catalog.get_product(first_id, ctx)
        _check(isinstance(single, dict), "isinstance(single, dict)")


async def assert_checkout_port_contract(
    checkout: CheckoutPort,
    ctx: RequestContext,
    *,
    sample_sku: str = "sku-1",
) -> None:
    """Verify a `CheckoutPort` supports create -> get -> update -> complete/cancel."""
    shop = Shop(checkout=checkout)

    def lines(qty: int):
        return {"line_items": [{"item": {"id": sample_sku}, "quantity": qty}]}

    created = await shop.handle_operation("create_checkout", {"checkout": lines(1)}, ctx)
    cid = created["id"]
    fetched = await shop.handle_operation("get_checkout", {"id": cid}, ctx)
    _check(fetched == created, "fetched == created")
    updated = await shop.handle_operation("update_checkout", {"id": cid, "checkout": lines(2)}, ctx)
    _check(updated["version"] == 2, 'updated["version"] == 2')
    canceled = await shop.handle_operation("cancel_checkout", {"id": cid}, ctx)
    _check(canceled["status"] == "canceled", 'canceled["status"] == "canceled"')


async def assert_signer_contract(signer: Signer) -> None:
    """Verify a `Signer` publishes only public JWKs and signs verifiably with `kid`/`alg`."""
    active = signer.public_jwk()
    _check("d" not in active, '"d" not in public_jwk()')
    _check(active.get("kid") == signer.kid, "public_jwk().kid == signer.kid")
    _check(alg_for_jwk(active) == signer.alg, "alg_for_jwk(public_jwk()) == signer.alg")
    jwks = published_jwks(signer)
    _check(all("d" not in jwk for jwk in jwks), "published JWKs are public")
    _check(any(j.get("kid") == signer.kid for j in jwks), "active key is published")
    payload = b"contract-test-payload"
    if verify_raw(active, await signer.sign(payload), payload) is not True:
        raise AssertionError("Port contract violation")


async def assert_idempotency_store_contract(store: IdempotencyStore) -> None:
    """Verify atomic reservation, scoped uniqueness, and completion."""
    body_hash = sha256_bytes(b'{"a":1}')
    first = await store.reserve(
        caller="https://agent.example",
        operation="create_checkout",
        key="k-contract-1",
        body_hash=body_hash,
        expires_at=9_999_999_999.0,
    )
    if first is not None:
        raise AssertionError("Port contract violation")
    dup = await store.reserve(
        caller="https://agent.example",
        operation="create_checkout",
        key="k-contract-1",
        body_hash=body_hash,
        expires_at=9_999_999_999.0,
    )
    if dup is None:
        raise AssertionError("Missing record or key")
    _check(dup.state == "in_progress", 'dup.state == "in_progress"')
    _check(dup.body_hash == body_hash, "dup.body_hash == body_hash")

    await store.complete(
        caller="https://agent.example",
        operation="create_checkout",
        key="k-contract-1",
        response={"id": "chk-1"},
    )
    done = await store.reserve(
        caller="https://agent.example",
        operation="create_checkout",
        key="k-contract-1",
        body_hash=body_hash,
        expires_at=9_999_999_999.0,
    )
    if done is None:
        raise AssertionError("Missing record or key")
    _check(done.state == "done", 'done.state == "done"')
    _check(done.response == {"id": "chk-1"}, 'done.response == {"id": "chk-1"}')
