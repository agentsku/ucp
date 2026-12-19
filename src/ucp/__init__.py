"""Python 3.15+ client for the Universal Commerce Protocol (UCP 2026-08-25).

`ucp.client.UCPClient` discovers a store through its `/.well-known/ucp` profile, negotiates a
version, transport and capabilities, and returns a `MerchantSession` with one client per
capability (catalog, carts, checkouts, orders, locations, Ask). Store replies are parsed into
typed models tolerantly: sparse products, missing fields and JSON-RPC errors on HTTP error
statuses are handled the way real stores send them. `ucp.testing.StubStore` is an in-memory
store for tests.
"""

from ucp.core import UNSET, Money, UCPError, UCPMessage, UCPResponse
lazy import ucp.client as client
lazy import ucp.protocol as protocol
lazy import ucp.testing as testing
lazy import ucp.transports as transports

__all__ = [
    "UNSET",
    "Money",
    "UCPError",
    "UCPMessage",
    "UCPResponse",
    "client",
    "protocol",
    "testing",
    "transports",
]
