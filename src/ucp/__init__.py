"""Python 3.15+ runtime for the Universal Commerce Protocol (UCP 2026-08-25).

Extensions, such as a payment extension that seals offers and gates completion, ship as separate
packages and plug in through `ucp.server.CheckoutExtension` and `ucp.client.ClientExtension`.
"""

from ucp.core import UNSET, Money, RequestContext, UCPMessage, UCPResponse
from ucp.jose import KeyRing, LocalSigner, Signer
lazy import ucp.client as client
lazy import ucp.protocol as protocol
lazy import ucp.server as server
lazy import ucp.transports as transports
lazy from ucp.server.app import MerchantApp

__all__ = [
    "UNSET",
    "KeyRing",
    "LocalSigner",
    "MerchantApp",
    "Money",
    "RequestContext",
    "Signer",
    "UCPMessage",
    "UCPResponse",
    "client",
    "protocol",
    "server",
    "transports",
]
