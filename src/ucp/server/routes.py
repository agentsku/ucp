"""The non-checkout operations: each a small handler calling one port.

Catalog, cart and order operations act for the caller; Location and Ask are read-only by
contract, so their ports receive `ctx.read_only=True` and must not change state.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import replace
from typing import Any

from ucp.core.context import RequestContext
from ucp.core.errors import UCPError
from ucp.protocol.operations import validate_patch, validate_read
from ucp.server.shop_ports import ShopPorts, require

type Handler = Callable[[ShopPorts, str, dict[str, Any], RequestContext], Awaitable[dict[str, Any]]]
"""Serves one operation: (ports, operation, payload, caller) -> response."""


def _catalog_body(payload: dict[str, Any]) -> dict[str, Any]:
    """The `catalog` request object, or the payload itself when it isn't wrapped."""
    return payload.get("catalog") or payload


async def _search_catalog(ports: ShopPorts, _op: str, payload: dict[str, Any], ctx: RequestContext):
    return await require(ports.catalog, "Catalog").search(_catalog_body(payload), ctx)


async def _lookup_catalog(ports: ShopPorts, _op: str, payload: dict[str, Any], ctx: RequestContext):
    ids = list(_catalog_body(payload).get("ids") or [])
    return await require(ports.catalog, "Catalog").lookup(ids, ctx)


async def _get_product(ports: ShopPorts, _op: str, payload: dict[str, Any], ctx: RequestContext):
    catalog = require(ports.catalog, "Catalog")
    product_id = str(_catalog_body(payload).get("id") or "")
    if not product_id:
        raise UCPError("get_product requires 'id'", code=400, reason="invalid_request")
    return await catalog.get_product(product_id, ctx)


async def _create_cart(ports: ShopPorts, op: str, payload: dict[str, Any], ctx: RequestContext):
    return await require(ports.cart, "Cart").create(validate_patch(op, payload), ctx)


async def _get_cart(ports: ShopPorts, _op: str, payload: dict[str, Any], ctx: RequestContext):
    return await require(ports.cart, "Cart").get(str(payload["id"]), ctx)


async def _update_cart(ports: ShopPorts, op: str, payload: dict[str, Any], ctx: RequestContext):
    cart = require(ports.cart, "Cart")
    return await cart.update(str(payload["id"]), validate_patch(op, payload), ctx)


async def _cancel_cart(ports: ShopPorts, _op: str, payload: dict[str, Any], ctx: RequestContext):
    return await require(ports.cart, "Cart").cancel(str(payload["id"]), ctx)


async def _get_order(ports: ShopPorts, _op: str, payload: dict[str, Any], ctx: RequestContext):
    return await require(ports.order, "Order").get(str(payload["id"]), ctx)


async def _search_locations(
    ports: ShopPorts, op: str, payload: dict[str, Any], ctx: RequestContext
):
    location = require(ports.location, "Location")
    return await location.search(validate_read(op, payload), replace(ctx, read_only=True))


async def _lookup_locations(
    ports: ShopPorts, op: str, payload: dict[str, Any], ctx: RequestContext
):
    location = require(ports.location, "Location")
    return await location.lookup(validate_read(op, payload), replace(ctx, read_only=True))


async def _ask_business(ports: ShopPorts, op: str, payload: dict[str, Any], ctx: RequestContext):
    ask = require(ports.ask, "Ask")
    return await ask.ask(validate_read(op, payload), replace(ctx, read_only=True))


ROUTES: dict[str, Handler] = {
    "search_catalog": _search_catalog,
    "lookup_catalog": _lookup_catalog,
    "get_product": _get_product,
    "create_cart": _create_cart,
    "get_cart": _get_cart,
    "update_cart": _update_cart,
    "cancel_cart": _cancel_cart,
    "get_order": _get_order,
    "search_locations": _search_locations,
    "lookup_locations": _lookup_locations,
    "ask_business": _ask_business,
}
"""Every non-checkout operation's handler."""


async def dispatch(
    ports: ShopPorts, operation: str, payload: dict[str, Any], ctx: RequestContext
) -> dict[str, Any]:
    """Serve a non-checkout `operation`, or a 404 `unknown_operation` error."""
    handler = ROUTES.get(operation)
    if handler is None:
        raise UCPError(
            f"Unknown UCP operation: {operation!r}", code=404, reason="unknown_operation"
        )
    return await handler(ports, operation, payload, ctx)
