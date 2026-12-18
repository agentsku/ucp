"""The ports and keys a merchant server runs on, shared by its parts."""

from __future__ import annotations

from dataclasses import dataclass

from ucp.core.errors import UCPError
from ucp.jose import Signer
from ucp.server.ports import (
    AskPort,
    CartPort,
    CatalogPort,
    CheckoutPort,
    LocationPort,
    OrderPort,
    OutboxStore,
    PaymentPort,
)


@dataclass(slots=True)
class ShopPorts:
    """The adapters a merchant server calls, one per capability, plus payment, signing keys and
    the webhook outbox. Mutable and shared: the server's parts read the same instance, so a port
    swapped after construction takes effect everywhere."""

    catalog: CatalogPort | None = None
    cart: CartPort | None = None
    checkout: CheckoutPort | None = None
    order: OrderPort | None = None
    location: LocationPort | None = None
    ask: AskPort | None = None
    payment: PaymentPort | None = None
    keys: Signer | None = None
    outbox: OutboxStore | None = None


def require[P](port: P | None, capability: str) -> P:
    """`port`, or a 404 `unsupported` error when the capability has no adapter."""
    if port is None:
        raise UCPError(f"{capability} capability is not enabled", code=404, reason="unsupported")
    return port
