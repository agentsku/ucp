"""One small client per UCP capability, each depending only on how to run an operation.

A `MerchantSession` exposes them as `session.catalog`, `.carts`, `.checkouts`, `.orders`,
`.locations` and `.business`; code that only searches the catalog depends on `CatalogClient`
alone (interface segregation), and any `OperationRunner` can drive them, so they are easy to fake.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Protocol

from ucp.core.errors import UCPError
from ucp.core.types import UNSET, UCPResponse
from ucp.protocol.models import Cart, CatalogItem, Checkout, Order
from ucp.protocol.versions import parse_cart, parse_catalog_item, parse_checkout, parse_order

if TYPE_CHECKING:
    from ucp.client.extensions import ClientExtension, PaymentExtension, PaymentPlan
    from ucp.client.ucp_client import MerchantSession

type Parse[T] = Callable[[str, dict[str, Any]], T]
"""Turns a merchant's raw response into a typed result: (merchant host, raw JSON) -> T."""


class OperationRunner(Protocol):
    """What the capability clients need: run one UCP operation and parse its response."""

    async def run[T](
        self,
        operation: str,
        payload: dict[str, Any],
        parse: Parse[T],
        *,
        idempotency_key: str | None = None,
        require_capability: str | None = None,
    ) -> UCPResponse[T]:
        """Invoke `operation` with `payload`, verify it, and parse the response with `parse`."""
        ...


def _unwrap(raw: dict[str, Any], key: str) -> dict[str, Any]:
    """`raw[key]` when the merchant wrapped the object, else `raw`."""
    inner = raw.get(key)
    return inner if isinstance(inner, dict) else raw


def catalog_items(host: str, raw: dict[str, Any]) -> tuple[CatalogItem, ...]:
    """The readable products of a search or lookup response."""
    raw_items = raw.get("products") or raw.get("items") or []
    return tuple(
        parsed
        for entry in (raw_items if isinstance(raw_items, list) else [])
        if isinstance(entry, dict)
        and (parsed := parse_catalog_item(entry, merchant_host=host)) is not None
    )


def _cart(host: str, raw: dict[str, Any]) -> Cart:
    return parse_cart(_unwrap(raw, "cart"), merchant_host=host)


def _checkout(host: str, raw: dict[str, Any]) -> Checkout:
    return parse_checkout(_unwrap(raw, "checkout"), merchant_host=host)


def document(_host: str, raw: dict[str, Any]) -> dict[str, Any]:
    """The raw response, unparsed."""
    return raw


def _with(body: dict[str, Any], **fields: Any) -> dict[str, Any]:
    """`body` plus the `fields` that are given (not None)."""
    return {**body, **{k: v for k, v in fields.items() if v is not None}}


def payment_idempotency_key(checkout: Checkout) -> str:
    """A deterministic completion key: retrying `pay()` for the same offer (same id and
    version) after a timeout is deduplicated by the merchant instead of charging again."""
    digest = hashlib.sha256(f"{checkout.id}\x00{checkout.version}".encode()).hexdigest()
    return f"pay_{digest[:32]}"


class CatalogClient:
    """The catalog: search, look up by id, and read one product."""

    def __init__(self, runner: OperationRunner) -> None:
        """Run catalog operations through `runner`."""
        self._run = runner.run

    async def search(
        self,
        query: str,
        *,
        limit: int = 20,
        context: dict[str, Any] | None = None,
        filters: dict[str, Any] | None = None,
        cursor: str | None = None,
    ) -> UCPResponse[tuple[CatalogItem, ...]]:
        """Search the catalog; pass the previous response's `page.cursor` for the next page."""
        pagination = {"cursor": cursor} if cursor else {"limit": limit}
        catalog = _with(
            {"query": query, "pagination": pagination}, context=context, filters=filters
        )
        return await self._run("search_catalog", {"catalog": catalog}, catalog_items)

    async def lookup(
        self,
        ids: Sequence[str],
        *,
        context: dict[str, Any] | None = None,
        filters: dict[str, Any] | None = None,
    ) -> UCPResponse[tuple[CatalogItem, ...]]:
        """The products with `ids` (unknown ones are left out)."""
        catalog = _with({"ids": list(ids)}, context=context, filters=filters)
        return await self._run("lookup_catalog", {"catalog": catalog}, catalog_items)

    async def product(
        self,
        product_id: str,
        *,
        selected: list[dict[str, str]] | None = None,
        preferences: list[str] | None = None,
        context: dict[str, Any] | None = None,
    ) -> UCPResponse[CatalogItem | None]:
        """One product in full, with the options `selected` resolved."""
        catalog = _with(
            {"id": product_id}, selected=selected, preferences=preferences, context=context
        )
        return await self._run(
            "get_product",
            {"catalog": catalog},
            lambda host, raw: parse_catalog_item(_unwrap(raw, "product"), merchant_host=host),
        )


class CartClient:
    """Pre-checkout carts."""

    def __init__(self, runner: OperationRunner) -> None:
        """Run cart operations through `runner`."""
        self._run = runner.run

    async def create(
        self, *, line_items: list[dict[str, Any]], idempotency_key: str | None = None
    ) -> UCPResponse[Cart]:
        """Open a cart holding `line_items`."""
        payload = {"cart": {"line_items": line_items}}
        return await self._run("create_cart", payload, _cart, idempotency_key=idempotency_key)

    async def get(self, cart_id: str) -> UCPResponse[Cart]:
        """The cart's current state."""
        return await self._run("get_cart", {"id": cart_id}, _cart)

    async def update(
        self, cart_id: str, *, line_items: Any = UNSET, idempotency_key: str | None = None
    ) -> UCPResponse[Cart]:
        """Replace the cart's line items (`UNSET` leaves them)."""
        cart: dict[str, Any] = {} if line_items is UNSET else {"line_items": line_items}
        payload = {"id": cart_id, "cart": cart}
        return await self._run("update_cart", payload, _cart, idempotency_key=idempotency_key)

    async def cancel(
        self, cart_id: str, *, idempotency_key: str | None = None
    ) -> UCPResponse[Cart]:
        """Close the cart."""
        return await self._run(
            "cancel_cart", {"id": cart_id}, _cart, idempotency_key=idempotency_key
        )


class CheckoutClient:
    """Checkout sessions, and `pay()`, which completes one through a negotiated payment
    extension when one governs it."""

    def __init__(self, session: MerchantSession, extensions: Sequence[ClientExtension]) -> None:
        """Run checkout operations through `session`; `extensions` may build payments."""
        self._session = session
        self._run = session.run
        self._extensions = tuple(extensions)

    async def create(
        self,
        *,
        line_items: list[dict[str, Any]],
        buyer: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> UCPResponse[Checkout]:
        """Open a checkout session for `line_items`."""
        payload = {"checkout": _with({"line_items": line_items}, buyer=buyer)}
        return await self._run(
            "create_checkout", payload, _checkout, idempotency_key=idempotency_key
        )

    async def get(self, checkout_id: str) -> UCPResponse[Checkout]:
        """The checkout's latest state."""
        return await self._run("get_checkout", {"id": checkout_id}, _checkout)

    async def update(
        self,
        checkout_id: str,
        *,
        line_items: Any = UNSET,
        buyer: Any = UNSET,
        fulfillment: Any = UNSET,
        version: int | None = None,
        idempotency_key: str | None = None,
    ) -> UCPResponse[Checkout]:
        """Change the checkout (`UNSET` fields are left as they are)."""
        checkout = {
            key: value
            for key, value in (
                ("line_items", line_items),
                ("buyer", buyer),
                ("fulfillment", fulfillment),
            )
            if value is not UNSET
        }
        if version is not None:
            checkout["version"] = version
        return await self._run(
            "update_checkout",
            {"id": checkout_id, "checkout": checkout},
            _checkout,
            idempotency_key=idempotency_key,
        )

    async def complete(
        self,
        checkout_id: str,
        *,
        payment: dict[str, Any],
        version: int | None = None,
        idempotency_key: str | None = None,
        extension_fields: Mapping[str, Mapping[str, Any]] | None = None,
        require_capability: str | None = None,
    ) -> UCPResponse[Checkout]:
        """Complete the checkout with `payment` and any extension blocks."""
        checkout: dict[str, Any] = {
            **{k: dict(v) for k, v in (extension_fields or {}).items()},
            "payment": payment,
        }
        if version is not None:
            checkout["version"] = version
        return await self._run(
            "complete_checkout",
            {"id": checkout_id, "checkout": checkout},
            _checkout,
            idempotency_key=idempotency_key,
            require_capability=require_capability,
        )

    async def cancel(
        self, checkout_id: str, *, idempotency_key: str | None = None
    ) -> UCPResponse[Checkout]:
        """Cancel the checkout."""
        return await self._run(
            "cancel_checkout", {"id": checkout_id}, _checkout, idempotency_key=idempotency_key
        )

    async def pay(
        self,
        checkout: Checkout | str,
        *,
        payment: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
        **options: Any,
    ) -> UCPResponse[Checkout]:
        """Complete a checkout in one call.

        Refreshes the checkout, requires `ready_for_complete`, and lets the negotiated
        `PaymentExtension` that governs it build the payment and its extension fields from
        `options`. Otherwise `payment` is sent as given. The completion uses a deterministic
        idempotency key, so retrying the same offer cannot charge twice.
        """
        current = (await self.get(checkout if isinstance(checkout, str) else checkout.id)).data
        _require_ready(current)
        ext, plan = await self._payment_plan(current, options)
        if plan is None and (payment is None or options):
            raise UCPError(
                "pay() needs `payment` (or options a negotiated payment extension accepts)"
            )
        try:
            result = await self.complete(
                current.id,
                payment=plan.payment if plan else payment or {},
                version=current.version,
                extension_fields=plan.extension_fields if plan else None,
                idempotency_key=idempotency_key or payment_idempotency_key(current),
                require_capability=ext.name if ext else None,
            )
        except UCPError as exc:
            if ext and plan:
                await ext.payment_settled(plan, result=None, error=exc)
            raise
        if ext and plan:
            await ext.payment_settled(plan, result=result.data, error=None)
        return result

    async def _payment_plan(
        self, checkout: Checkout, options: dict[str, Any]
    ) -> tuple[PaymentExtension | None, PaymentPlan | None]:
        """The one negotiated payment extension that claims `checkout`, and its plan."""
        from ucp.client.extensions import PaymentExtension

        plans = []
        for ext in self._extensions:
            if isinstance(ext, PaymentExtension) and self._session.supports(ext.name):
                plan = await ext.prepare_payment(self._session, checkout, options)
                if plan is not None:
                    plans.append((ext, plan))
        if len(plans) > 1:
            raise UCPError("More than one payment extension claimed the checkout")
        return plans[0] if plans else (None, None)


def _require_ready(checkout: Checkout) -> None:
    """Refuse to pay a checkout that isn't `ready_for_complete`."""
    if checkout.status != "ready_for_complete":
        raise UCPError(
            f"Checkout is {checkout.status}, not ready for payment",
            code=409,
            reason="requires_escalation"
            if checkout.status == "requires_escalation"
            else "checkout_not_ready",
        )


class OrderClient:
    """Orders the merchant created from completed checkouts."""

    def __init__(self, runner: OperationRunner) -> None:
        """Run order operations through `runner`."""
        self._run = runner.run

    async def get(self, order_id: str) -> UCPResponse[Order]:
        """The order, with its fulfillment events."""
        return await self._run(
            "get_order",
            {"id": order_id},
            lambda host, raw: parse_order(_unwrap(raw, "order"), merchant_host=host),
        )


class LocationClient:
    """The merchant's physical locations (read-only)."""

    def __init__(self, runner: OperationRunner) -> None:
        """Run location operations through `runner`."""
        self._run = runner.run

    async def search(self, **request: Any) -> UCPResponse[dict[str, Any]]:
        """Search locations (`LocationSearchRequest` fields as keywords)."""
        return await self._run(
            "search_locations",
            {"location": request},
            document,
            require_capability="dev.ucp.common.location.search",
        )

    async def lookup(self, ids: Sequence[str], **request: Any) -> UCPResponse[dict[str, Any]]:
        """Look up locations by id."""
        return await self._run(
            "lookup_locations",
            {"location": {"ids": list(ids), **request}},
            document,
            require_capability="dev.ucp.common.location.lookup",
        )


class BusinessClient:
    """Questions the merchant answers itself (UCP Ask; read-only, never evidence of an action)."""

    def __init__(self, runner: OperationRunner) -> None:
        """Run Ask through `runner`."""
        self._run = runner.run

    async def ask(self, query: str, **request: Any) -> UCPResponse[dict[str, Any]]:
        """The merchant's answer to `query` (`AskRequest` fields as keywords)."""
        return await self._run(
            "ask_business",
            {"ask": {"query": query, **request}},
            document,
            require_capability="dev.ucp.common.ask",
        )
