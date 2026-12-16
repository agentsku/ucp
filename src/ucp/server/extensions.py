"""Open/Closed checkout extension registry for `MerchantServer`.

A `CheckoutExtension` is a UCP extension of `dev.ucp.shopping.checkout` that seals checkout
offers and gates completion (for example AP2 mandates, `dev.ucp.common.payment.ap2_mandate`,
shipped by the separate `ap2` package). The server stays extension-agnostic: it advertises the
capability, lets the extension seal every offer it locks, lets it verify and authorize the
completion instead of the plain `PaymentPort.authorize` call, and lets it attest the outcome
(for example a signed receipt) on success and on rejection.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from ucp.core.context import RequestContext
    from ucp.core.errors import UCPError
    from ucp.jose import Signer
    from ucp.server.ports import CheckoutRecord, PaymentPort

type Authorizer = Callable[[str], Awaitable[dict[str, Any]]]
"""Authorize the payment under the committed idempotency reference `key`."""


@runtime_checkable
class CheckoutExtension(Protocol):
    """Extension sealing checkout offers and gating `complete_checkout`."""

    @property
    def name(self) -> str:
        """Reverse-DNS capability name advertised in `/.well-known/ucp`."""
        ...

    @property
    def extends(self) -> str:
        """Parent capability (normally `dev.ucp.shopping.checkout`)."""
        ...

    @property
    def field(self) -> str:
        """Checkout wire field owned by the extension (e.g. `ap2`), stripped on every change."""
        ...

    def validate(self, signer: Signer | None) -> None:
        """Raise `ValueError` at server construction if the extension cannot run."""
        ...

    def requires(self, ctx: RequestContext) -> bool:
        """Return True if offers made to `ctx` must be sealed (security-locked)."""
        ...

    async def seal(
        self, snapshot: dict[str, Any], *, signer: Signer, ctx: RequestContext
    ) -> tuple[dict[str, Any], str]:
        """Return `(public wire block, private seal)` for a locked checkout offer."""
        ...

    async def prepare(
        self,
        record: CheckoutRecord,
        patch: dict[str, Any],
        *,
        signer: Signer,
        payment: PaymentPort,
        ctx: RequestContext,
    ) -> Authorizer:
        """Verify the completion before any state change and return its payment authorizer."""
        ...

    async def attest(
        self,
        patch: dict[str, Any],
        completed: dict[str, Any] | None,
        *,
        error: UCPError | None,
        signer: Signer,
        ctx: RequestContext,
    ) -> dict[str, Any] | None:
        """Return a wire block for the completion outcome, or None.

        Called with the completed checkout on success, or with the `error` raised by `prepare`
        or the authorization (`completed=None`). The block is returned under `field` in the
        completed checkout, or in the error body's `details`.
        """
        ...


__all__ = ["Authorizer", "CheckoutExtension"]
