"""The UCP operations a client can call: their REST routes and the capability each needs."""

from __future__ import annotations

ROUTES: frozendict[str, tuple[str, str, str | None]] = frozendict(
    {
        "search_catalog": ("POST", "/catalog/search", "catalog"),
        "lookup_catalog": ("POST", "/catalog/lookup", "catalog"),
        "get_product": ("POST", "/catalog/product", "catalog"),
        "create_cart": ("POST", "/carts", "cart"),
        "get_cart": ("GET", "/carts/{id}", None),
        "update_cart": ("PUT", "/carts/{id}", "cart"),
        "cancel_cart": ("POST", "/carts/{id}/cancel", None),
        "create_checkout": ("POST", "/checkout-sessions", "checkout"),
        "get_checkout": ("GET", "/checkout-sessions/{id}", None),
        "update_checkout": ("PUT", "/checkout-sessions/{id}", "checkout"),
        "complete_checkout": ("POST", "/checkout-sessions/{id}/complete", "checkout"),
        "cancel_checkout": ("POST", "/checkout-sessions/{id}/cancel", None),
        "get_order": ("GET", "/orders/{id}", None),
        "search_locations": ("POST", "/locations/search", "location"),
        "lookup_locations": ("POST", "/locations/lookup", "location"),
        "ask_business": ("POST", "/ask", "ask"),
    }
)
"""Operation name to (HTTP method, REST path, body key). Location and Ask belong to the read-only
`dev.ucp.common` service (PROTO-14)."""

OPERATION_CAPABILITIES: frozendict[str, str] = frozendict(
    {
        "search_catalog": "dev.ucp.shopping.catalog",
        "lookup_catalog": "dev.ucp.shopping.catalog",
        "get_product": "dev.ucp.shopping.catalog",
        "create_cart": "dev.ucp.shopping.cart",
        "get_cart": "dev.ucp.shopping.cart",
        "update_cart": "dev.ucp.shopping.cart",
        "cancel_cart": "dev.ucp.shopping.cart",
        "create_checkout": "dev.ucp.shopping.checkout",
        "get_checkout": "dev.ucp.shopping.checkout",
        "update_checkout": "dev.ucp.shopping.checkout",
        "complete_checkout": "dev.ucp.shopping.checkout",
        "cancel_checkout": "dev.ucp.shopping.checkout",
        "get_order": "dev.ucp.shopping.order",
        "search_locations": "dev.ucp.common.location.search",
        "lookup_locations": "dev.ucp.common.location.lookup",
        "ask_business": "dev.ucp.common.ask",
    }
)
"""The UCP capability every operation belongs to (the capability gate checks it, SEC-07)."""
