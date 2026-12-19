"""Checkout completion & payment state machine without any extension."""

from __future__ import annotations

from typing import Any

import pytest

from ucp.core import ConflictError, RequestContext, UCPError
from ucp.testing import FakePaymentPort, create_fake_shop, fake_payment

CTX = RequestContext("https://agent.example")
CREATE = {"checkout": {"line_items": [{"item": {"id": "sku-sneakers-42"}, "quantity": 1}]}}


async def _create(shop) -> dict[str, Any]:
    return await shop.handle_operation("create_checkout", CREATE, CTX)


async def _complete(shop, cid: str) -> dict[str, Any]:
    return await shop.handle_operation(
        "complete_checkout", {"id": cid, "checkout": {"payment": fake_payment()}}, CTX
    )


async def test_timeout_stays_pending_then_reconciles_to_completed() -> None:
    """Checks, in order:

    - A checkout in `complete_in_progress` cannot be updated.
    - BUG-08: retrying the completion reconciles the recorded attempt instead of deadlocking, and
      charges nothing new.
    - Reconciling an already completed checkout returns the same result (idempotent).
    """
    shop = create_fake_shop(payment_mode="timeout")
    created = await _create(shop)
    pending = await _complete(shop, created["id"])
    assert pending["status"] == "complete_in_progress"
    with pytest.raises(UCPError):
        await shop.handle_operation(
            "update_checkout", {"id": created["id"], "checkout": {"buyer": {}}}, CTX
        )
    assert isinstance(shop.ports.payment, FakePaymentPort)
    attempts = dict(shop.ports.payment._records)
    completed = await _complete(shop, created["id"])
    assert completed["status"] == "completed" and completed["order"]["id"]
    assert shop.ports.payment._records == attempts
    assert await shop.reconcile_checkout(created["id"]) == completed


async def test_pending_provider_and_reconcile_outcomes() -> None:
    """Re-priced for another instrument."""
    shop = create_fake_shop(payment_mode="pending")
    created = await _create(shop)
    assert (await _complete(shop, created["id"]))["status"] == "complete_in_progress"
    assert (await shop.reconcile_checkout(created["id"]))["status"] == "complete_in_progress"

    assert isinstance(shop.ports.payment, FakePaymentPort) and shop.ports.checkout is not None
    record = await shop.ports.checkout.load(created["id"], CTX)
    shop.ports.payment._records[record.payment_key or ""] = {"status": "declined"}
    reoffered = await shop.reconcile_checkout(created["id"])
    assert reoffered["status"] == "ready_for_complete"
    assert reoffered["version"] > record.snapshot["version"]
    assert (await shop.ports.checkout.load(created["id"], CTX)).payment_key is None

    other = await _create(shop)
    await _complete(shop, other["id"])
    shop.ports.payment = None
    with pytest.raises(UCPError, match="Missing payment reference or provider"):
        await shop.reconcile_checkout(other["id"])


@pytest.mark.parametrize("mode", ["fail", "declined-result"])
async def test_declines_roll_back_to_incomplete(mode: str) -> None:
    """BUG-08: rolled back and re-offered, so the buyer can retry without an extra update."""

    class DeclinedResult(FakePaymentPort):
        async def authorize(self, checkout, instrument, key):
            return {"key": key, "status": "declined"}

    payment = DeclinedResult() if mode == "declined-result" else FakePaymentPort(mode="fail")
    shop = create_fake_shop(payment=payment)
    created = await _create(shop)
    with pytest.raises(UCPError) as err:
        await _complete(shop, created["id"])
    assert err.value.http_status == 402
    current = await shop.handle_operation("get_checkout", {"id": created["id"]}, CTX)
    assert current["status"] == "ready_for_complete"
    assert current["version"] > created["version"]
    with pytest.raises(UCPError) as again:
        await _complete(shop, created["id"])
    assert again.value.http_status == 402


async def test_a_declined_checkout_that_cannot_be_repriced_stays_incomplete() -> None:
    class SoldOut(FakePaymentPort):
        async def authorize(self, checkout, instrument, key):
            return {"key": key, "status": "declined"}

    shop = create_fake_shop(payment=SoldOut())
    created = await _create(shop)
    assert shop.ports.checkout is not None

    async def gone(data, ctx, previous=None):
        raise UCPError("Item is out of stock", code=409, reason="out_of_stock")

    shop.ports.checkout.price = gone  # ty: ignore[invalid-assignment]
    with pytest.raises(UCPError):
        await _complete(shop, created["id"])
    current = await shop.handle_operation("get_checkout", {"id": created["id"]}, CTX)
    assert current["status"] == "incomplete"
    with pytest.raises(ConflictError, match="not ready"):
        await _complete(shop, created["id"])


async def test_provider_server_errors_keep_the_attempt_pending() -> None:
    class Broken(FakePaymentPort):
        async def authorize(self, checkout, instrument, key):
            raise UCPError("gateway exploded", code=502)

    shop = create_fake_shop(payment=Broken())
    created = await _create(shop)
    with pytest.raises(UCPError, match="exploded"):
        await _complete(shop, created["id"])
    current = await shop.handle_operation("get_checkout", {"id": created["id"]}, CTX)
    assert current["status"] == "complete_in_progress"


async def test_completion_guards() -> None:
    shop = create_fake_shop()
    created = await _create(shop)
    shop.complete_checkout_enabled = False
    with pytest.raises(UCPError, match="disabled") as err:
        await _complete(shop, created["id"])
    assert err.value.reason == "checkout_disabled"
    shop.complete_checkout_enabled = True

    no_payment = create_fake_shop(with_payment=False)
    unpaid = await _create(no_payment)
    with pytest.raises(UCPError, match="No payment provider"):
        await _complete(no_payment, unpaid["id"])

    handoff = create_fake_shop(with_payment=False, handoff_base_url="https://shop.example/pay")
    offered = await _create(handoff)
    assert offered["continue_url"] == f"https://shop.example/pay/{offered['id']}"
    assert await _complete(handoff, offered["id"]) == offered


async def test_invalid_operations_are_rejected() -> None:
    shop = create_fake_shop()
    for operation, payload in [
        ("get_product", {"catalog": {}}),
        ("get_checkout", {}),
        ("frobnicate_checkout", {"id": "x"}),
        ("nope", {}),
    ]:
        with pytest.raises(UCPError) as err:
            await shop.handle_operation(operation, payload, CTX)
        assert err.value.http_status in (400, 404)


async def test_adapter_identity_and_id_invariants(monkeypatch: pytest.MonkeyPatch) -> None:
    shop = create_fake_shop()
    created = await _create(shop)
    port = shop.ports.checkout
    assert port is not None
    original_price = port.price

    async def renamed(data, ctx, previous=None):
        snapshot = await original_price(data, ctx, previous)
        return {**snapshot, "id": "someone-else"}

    monkeypatch.setattr(port, "price", renamed)
    with pytest.raises(UCPError, match="identity changed"):
        await shop.handle_operation("update_checkout", {"id": created["id"], "checkout": {}}, CTX)

    async def anonymous(data, ctx, previous=None):
        return {**(await original_price(data, ctx, previous)), "id": ""}

    monkeypatch.setattr(port, "price", anonymous)
    with pytest.raises(UCPError, match="Missing checkout ID"):
        await _create(shop)
