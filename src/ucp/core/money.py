"""Exact minor-unit monetary value object (ISO 4217) with zero external dependencies."""

from __future__ import annotations

from typing import Annotated

from pydantic import AfterValidator, AliasChoices, BaseModel, Field

_ZERO_DECIMAL: frozenset[str] = frozenset(
    {
        "BIF",
        "CLP",
        "DJF",
        "GNF",
        "ISK",
        "JPY",
        "KMF",
        "KRW",
        "PYG",
        "RWF",
        "UGX",
        "UYI",
        "VND",
        "VUV",
        "XAF",
        "XOF",
        "XPF",
    }
)
_THREE_DECIMAL: frozenset[str] = frozenset({"BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND"})
_FOUR_DECIMAL: frozenset[str] = frozenset({"CLF", "UYW"})
_NO_MINOR_UNIT: frozenset[str] = frozenset(
    {
        "XAG",
        "XAU",
        "XBA",
        "XBB",
        "XBC",
        "XBD",
        "XDR",
        "XPD",
        "XPT",
        "XSU",
        "XTS",
        "XUA",
        "XXX",
    }
)
_TWO_DECIMAL: frozenset[str] = frozenset(
    {
        "AED",
        "AFN",
        "ALL",
        "AMD",
        "ANG",
        "AOA",
        "ARS",
        "AUD",
        "AWG",
        "AZN",
        "BAM",
        "BBD",
        "BDT",
        "BGN",
        "BMD",
        "BND",
        "BOB",
        "BOV",
        "BRL",
        "BSD",
        "BTN",
        "BWP",
        "BYN",
        "BZD",
        "CAD",
        "CDF",
        "CHE",
        "CHF",
        "CHW",
        "CNY",
        "COP",
        "COU",
        "CRC",
        "CUP",
        "CVE",
        "CZK",
        "DKK",
        "DOP",
        "DZD",
        "EGP",
        "ERN",
        "ETB",
        "EUR",
        "FJD",
        "FKP",
        "GBP",
        "GEL",
        "GHS",
        "GIP",
        "GMD",
        "GTQ",
        "GYD",
        "HKD",
        "HNL",
        "HTG",
        "HUF",
        "IDR",
        "ILS",
        "INR",
        "IRR",
        "JMD",
        "KES",
        "KGS",
        "KHR",
        "KPW",
        "KYD",
        "KZT",
        "LAK",
        "LBP",
        "LKR",
        "LRD",
        "LSL",
        "MAD",
        "MDL",
        "MGA",
        "MKD",
        "MMK",
        "MNT",
        "MOP",
        "MRU",
        "MUR",
        "MVR",
        "MWK",
        "MXN",
        "MXV",
        "MYR",
        "MZN",
        "NAD",
        "NGN",
        "NIO",
        "NOK",
        "NPR",
        "NZD",
        "PAB",
        "PEN",
        "PGK",
        "PHP",
        "PKR",
        "PLN",
        "QAR",
        "RON",
        "RSD",
        "RUB",
        "SAR",
        "SBD",
        "SCR",
        "SDG",
        "SEK",
        "SGD",
        "SHP",
        "SLE",
        "SOS",
        "SRD",
        "SSP",
        "STN",
        "SVC",
        "SYP",
        "SZL",
        "THB",
        "TJS",
        "TMT",
        "TOP",
        "TRY",
        "TTD",
        "TWD",
        "TZS",
        "UAH",
        "USD",
        "USN",
        "UYU",
        "UZS",
        "VED",
        "VES",
        "WST",
        "XCD",
        "XCG",
        "YER",
        "ZAR",
        "ZMW",
        "ZWG",
    }
)


def _exponent(code: str) -> int:
    if code in _TWO_DECIMAL:
        return 2
    if code in _ZERO_DECIMAL:
        return 0
    if code in _THREE_DECIMAL:
        return 3
    if code in _FOUR_DECIMAL:
        return 4
    if code in _NO_MINOR_UNIT:
        raise ValueError("Currency has no minor-unit exponent")
    raise ValueError("Unsupported ISO 4217 currency")


def validate_currency(value: str) -> str:
    """Validate an exact uppercase ISO 4217 monetary currency code."""
    _exponent(value)
    return value


def normalize_currency(value: str) -> str:
    """Normalize a wire code without folding Unicode lookalikes into valid ISO codes."""
    return validate_currency(value.upper() if value.isascii() else value)


def minor_unit_exponent(currency: str) -> int:
    """Return the ISO 4217 minor-unit exponent for a monetary currency."""
    return _exponent(currency.upper() if currency.isascii() else currency)


class Money(BaseModel, frozen=True):
    """Exact minor-unit monetary value (e.g. cents, tetri) paired with an ISO 4217 currency."""

    amount_minor: int = Field(
        strict=True, ge=0, validation_alias=AliasChoices("amount_minor", "amount")
    )
    currency: Annotated[str, AfterValidator(normalize_currency)]
    """ISO 4217 code; ASCII input is upper-cased (`"usd"` -> `"USD"`), lookalikes are rejected."""

    @property
    def amount(self) -> int:
        """Minor-unit integer amount (alias for `amount_minor`)."""
        return self.amount_minor

    def __add__(self, other: Money) -> Money:
        if self.currency != other.currency:
            raise ValueError("currency mismatch")
        return Money(amount_minor=self.amount_minor + other.amount_minor, currency=self.currency)

    def __sub__(self, other: Money) -> Money:
        if self.currency != other.currency:
            raise ValueError("currency mismatch")
        if self.amount_minor < other.amount_minor:
            raise ValueError("resulting monetary amount cannot be negative")
        return Money(amount_minor=self.amount_minor - other.amount_minor, currency=self.currency)
