"""Open/Closed agent-side extension hooks for `UCPClient`.

A `ClientExtension` declares a capability in the agent profile and verifies every response
to an operation it cares about against the merchant's published `keys[]` (for example a
payment extension checking the merchant's signature on an offer). Raising
`UCPError(reason="key_not_found")` makes the client refresh `/.well-known/ucp` once and retry.

A `PaymentExtension` additionally builds the completion of checkouts it recognizes, which is
what makes `MerchantSession.pay()` a single call (a mandate-based extension signs there).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from ucp.client.ucp_client import MerchantSession
    from ucp.core.errors import UCPError
    from ucp.protocol.models import Checkout


@runtime_checkable
class ClientExtension(Protocol):
    """Agent-side UCP extension negotiated and enforced by `UCPClient`."""

    @property
    def name(self) -> str:
        """Reverse-DNS capability the agent declares in its profile."""
        ...

    def verify_response(
        self,
        operation: str,
        raw: Mapping[str, Any],
        signing_keys: Sequence[Mapping[str, Any]],
    ) -> None:
        """Raise `UCPError` if the merchant response violates the extension."""
        ...


@dataclass(frozen=True, slots=True)
class PaymentPlan:
    """How a `PaymentExtension` completes one checkout."""

    payment: dict[str, Any]
    """The `payment` object (`instruments`, ...) of the completion request."""
    extension_fields: dict[str, dict[str, Any]] = field(default_factory=dict)
    """Extension blocks added to the completion, by wire field (e.g. `{"<field>": {...}}`)."""
    state: Any = None
    """Opaque extension state handed back to `payment_settled`."""


@runtime_checkable
class PaymentExtension(ClientExtension, Protocol):
    """A `ClientExtension` that prepares checkout completions for `MerchantSession.pay()`."""

    async def prepare_payment(
        self, session: MerchantSession, checkout: Checkout, options: Mapping[str, Any]
    ) -> PaymentPlan | None:
        """Return a plan for checkouts this extension governs, else None.

        `options` are the extra keyword arguments given to `pay()`.
        """
        ...

    async def payment_settled(
        self, plan: PaymentPlan, *, result: Checkout | None, error: UCPError | None
    ) -> None:
        """Called once with the outcome of a planned completion (success or failure)."""
        ...


__all__ = ["ClientExtension", "PaymentExtension", "PaymentPlan"]
