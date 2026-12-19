import pytest
from pydantic import ValidationError

from ucp.core import (
    Money,
    minor_unit_exponent,
    normalize_currency,
)

AP2_EXTENSION = "dev.ucp.common.payment.ap2_mandate"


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
