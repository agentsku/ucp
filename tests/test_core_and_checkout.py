import pytest
from pydantic import ValidationError

from ucp.core import (
    FakeClock,
    IllegalTransitionError,
    Money,
    RequestContext,
    SystemClock,
    minor_unit_exponent,
    new_id,
    new_idempotency_key,
    new_trace_id,
    normalize_currency,
)
from ucp.protocol import (
    build_ucp_profile,
    guard_checkout_mutable,
    handoff_checkout,
    negotiate,
    transition,
    verify_totals_unchanged,
)
from ucp.protocol.checkout import extract_checkout_total

AP2_EXTENSION = "dev.ucp.common.payment.ap2_mandate"  # sample extension name


def test_money_arithmetic_and_strict_validation() -> None:
    a = Money(amount_minor=500, currency="USD")
    b = Money.model_validate({"amount": 250, "currency": "USD"})
    assert a.amount == 500
    assert (a + b) == Money(amount_minor=750, currency="USD")
    assert (a - b) == Money(amount_minor=250, currency="USD")
    assert minor_unit_exponent("JPY") == 0
    assert minor_unit_exponent("GEL") == 2
    assert minor_unit_exponent("KWD") == 3
    assert minor_unit_exponent("CLF") == 4
    assert normalize_currency("eur") == "EUR"

    with pytest.raises(ValueError, match="no minor-unit exponent"):
        minor_unit_exponent("XAU")
    with pytest.raises(ValueError, match="Unsupported ISO 4217"):
        minor_unit_exponent("ZZZ")
    with pytest.raises(ValueError, match="Unsupported ISO 4217"):
        normalize_currency("us\u217e")
    with pytest.raises(ValueError, match="currency mismatch"):
        _ = a + Money(amount_minor=100, currency="EUR")
    with pytest.raises(ValueError, match="currency mismatch"):
        _ = a - Money(amount_minor=100, currency="EUR")
    with pytest.raises(ValueError, match="negative"):
        _ = b - a
    with pytest.raises((TypeError, ValidationError)):
        Money.model_validate({"amount_minor": 12.5, "currency": "USD"})
    with pytest.raises((TypeError, ValidationError)):
        Money(amount_minor=True, currency="USD")  # type: ignore[arg-type]
    assert Money(amount_minor=100, currency="usd").currency == "USD"
    for bad in ("US", "USDX", "\uff35\uff33\uff24", "XAU", "ZZZ"):
        with pytest.raises(ValidationError):
            Money(amount_minor=100, currency=bad)


def test_clock_ids_and_request_context() -> None:
    sys_clk = SystemClock()
    assert sys_clk.now() > 0
    assert sys_clk.utc_now().tzinfo is not None

    clk = FakeClock(1000.0)
    assert clk.now() == 0.0
    assert clk.advance(30.5) == 1030.5
    assert clk.now() == 30.5
    assert int(clk.utc_now().timestamp()) == 1030
    with pytest.raises(ValueError, match="backwards"):
        clk.advance(-1.0)

    assert new_id("chk_").startswith("chk_")
    assert len(new_trace_id()) == 36
    assert len(new_idempotency_key()) == 36

    ctx = RequestContext(caller_profile_url="https://agent.example")
    traced = ctx.with_trace()
    assert traced.trace_id
    assert traced.with_trace() is traced


def test_checkout_state_machine_and_guards() -> None:
    assert transition("incomplete", "incomplete") == "incomplete"
    assert transition("incomplete", "ready_for_complete") == "ready_for_complete"
    assert transition("ready_for_complete", "complete_in_progress") == "complete_in_progress"
    assert transition("complete_in_progress", "completed") == "completed"

    with pytest.raises(IllegalTransitionError, match="illegal checkout transition"):
        transition("completed", "canceled")
    with pytest.raises(IllegalTransitionError, match="unknown checkout status"):
        transition("bogus", "canceled")

    guard_checkout_mutable("ready_for_complete")
    with pytest.raises(Exception, match="completion is in progress"):
        guard_checkout_mutable("complete_in_progress")
    with pytest.raises(Exception, match="already completed"):
        guard_checkout_mutable("completed")

    assert extract_checkout_total({"totals": [{"type": "total", "amount": 1200}]}) == Money(
        amount_minor=1200, currency="USD"
    )
    assert extract_checkout_total(
        {"totals": [{"type": "total", "amount": 900}], "currency": "EUR"}
    ) == Money(amount_minor=900, currency="EUR")
    assert extract_checkout_total({}) is None

    verify_totals_unchanged(
        Money(amount_minor=100, currency="USD"), Money(amount_minor=100, currency="USD")
    )
    with pytest.raises(Exception, match="changed"):
        verify_totals_unchanged(
            Money(amount_minor=100, currency="USD"), Money(amount_minor=200, currency="USD")
        )

    esc = handoff_checkout(
        {"id": "c1", "status": "incomplete"}, continue_url="https://shop.example/pay/c1"
    )
    assert esc["status"] == "requires_escalation"
    assert esc["continue_url"] == "https://shop.example/pay/c1"


def test_negotiate_and_build_profile() -> None:
    business = {
        "dev.ucp.shopping.catalog": [{"version": "2026-01-11"}, {"version": "2026-08-25"}],
        AP2_EXTENSION: [{"version": "2026-08-25", "extends": "dev.ucp.shopping.checkout"}],
        "dev.ucp.ext.grandchild": [{"version": "2026-08-25", "extends": [AP2_EXTENSION]}],
    }
    platform = {
        "dev.ucp.shopping.catalog": [{"version": "2026-08-25"}],
        AP2_EXTENSION: [{"version": "2026-08-25"}],
        "dev.ucp.ext.grandchild": [{"version": "2026-08-25"}],
    }
    active = negotiate(business, platform)
    assert set(active) == {"dev.ucp.shopping.catalog"}

    doc = build_ucp_profile(
        version_profiles={"2026-04-08": "https://shop.example/.well-known/ucp/2026-04-08"},
        map_order={"payment_handlers": ["com.example.pay"]},
        services={
            "dev.ucp.shopping": [
                {
                    "version": "2026-08-25",
                    "transport": "mcp",
                    "endpoint": "https://shop.example/mcp",
                }
            ]
        },
        capabilities={"dev.ucp.shopping.catalog": [{"version": "2026-08-25"}]},
        keys=[{"kty": "EC", "crv": "P-256", "kid": "k1", "x": "a", "y": "b"}],
    )
    assert doc["ucp"]["supported_versions"] == {
        "2026-04-08": "https://shop.example/.well-known/ucp/2026-04-08"
    }
    assert doc["ucp"]["payment_handlers"] == {}
    assert doc["ucp"]["map_order"] == {"payment_handlers": ["com.example.pay"]}
    assert len(doc["keys"]) == 1
