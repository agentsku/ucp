"""UCP checkout lifecycle state machine, guards, and handoff helpers."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import AwareDatetime, TypeAdapter, ValidationError

from ucp.core.errors import ConflictError, IllegalTransitionError
from ucp.core.money import Money, normalize_currency
from ucp.protocol.versions import normalize_totals

_EXPIRY = TypeAdapter(AwareDatetime)

type CheckoutStatus = Literal[
    "incomplete",
    "requires_escalation",
    "ready_for_complete",
    "complete_in_progress",
    "completed",
    "canceled",
]

ALLOWED: frozendict[str, frozenset[str]] = frozendict(
    {
        "incomplete": frozenset({"requires_escalation", "ready_for_complete", "canceled"}),
        "requires_escalation": frozenset(
            {"incomplete", "ready_for_complete", "completed", "canceled"}
        ),
        "ready_for_complete": frozenset(
            {"incomplete", "requires_escalation", "complete_in_progress", "completed", "canceled"}
        ),
        "complete_in_progress": frozenset(
            {"incomplete", "requires_escalation", "completed", "canceled"}
        ),
        "completed": frozenset(),
        "canceled": frozenset(),
    }
)


def transition(current: str, new: str) -> str:
    """Validate and return the next checkout status, raising IllegalTransitionError if illegal."""
    if current not in ALLOWED:
        raise IllegalTransitionError(f"unknown checkout status: {current!r}")
    if new != current and new not in ALLOWED[current]:
        raise IllegalTransitionError(f"illegal checkout transition: {current} -> {new}")
    return new


def guard_checkout_mutable(status: str) -> None:
    """Block updates or duplicate completion while `complete_in_progress` or terminal."""
    if status == "complete_in_progress":
        raise ConflictError(
            "Checkout cannot be modified while completion is in progress",
            reason="complete_in_progress",
        )
    if status in ("completed", "canceled"):
        raise ConflictError(
            f"Checkout is already {status} and cannot be modified",
            reason="checkout_terminal",
        )


def extract_checkout_total(checkout: dict[str, Any]) -> Money | None:
    """Extract the `total` Money from a raw checkout payload."""
    currency = normalize_currency(str(checkout.get("currency") or "USD"))
    return normalize_totals(checkout, currency).get("total")


def payment_total(checkout: dict[str, Any]) -> Money | None:
    """Only approve an unambiguous integer total with an explicit checkout currency."""
    currency = checkout.get("currency")
    totals = checkout.get("totals")
    if (
        not isinstance(currency, str)
        or not currency
        or "total" in checkout
        or not isinstance(totals, list)
        or any(not isinstance(t, dict) or type(t.get("amount")) is not int for t in totals)
    ):
        return None
    try:
        return extract_checkout_total(checkout)
    except ValueError:
        return None


def checkout_expired(checkout: dict[str, Any], now: datetime) -> bool:
    """Treat an invalid expiration as unusable for a new authorization."""
    expires = checkout.get("expires_at")
    if expires is None:
        return False
    try:
        return not isinstance(expires, str) or _EXPIRY.validate_python(expires) <= now
    except ValidationError:
        return True


def verify_totals_unchanged(expected: Money | None, current: Money | None) -> None:
    """Ensure price did not change after approval; if it did, require new buyer approval."""
    if expected is not None and current != expected:
        raise ConflictError(
            f"Checkout total changed from {expected} to {current}; new approval required",
            reason="price_changed",
        )


def handoff_checkout(checkout: dict[str, Any], *, continue_url: str) -> dict[str, Any]:
    """Return a checkout snapshot transitioning to `requires_escalation` with `continue_url`."""
    current = str(checkout.get("status") or "incomplete")
    next_status = transition(current, "requires_escalation")
    return {**checkout, "status": next_status, "continue_url": continue_url}
