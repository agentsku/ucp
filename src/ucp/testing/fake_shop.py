"""In-memory fake shop adapters (Catalog, Cart, Checkout, Order, Payment) for tests and demos."""

from __future__ import annotations

from collections.abc import Sequence
from copy import deepcopy
from typing import Any

from ucp.core.clock import Clock, SystemClock
from ucp.core.context import RequestContext
from ucp.core.errors import AuthorizationError, ConflictError, UCPError
from ucp.core.ids import new_id
from ucp.jose import LocalSigner, Signer
from ucp.server.extensions import CheckoutExtension
from ucp.server.ports import CheckoutRecord, PaymentPort
from ucp.server.shop import Shop
from ucp.testing.stores import FakeOutboxStore

DEFAULT_DEMO_PRODUCTS: tuple[dict[str, Any], ...] = (
    {
        "id": "prod-sneakers",
        "title": "White Sneakers",
        "brand": "Scoutelle",
        "description": {"plain": "White leather sneakers"},
        "price_range": {
            "min": {"amount": 8900, "currency": "USD"},
            "max": {"amount": 8900, "currency": "USD"},
        },
        "variants": [
            {
                "id": "sku-sneakers-42",
                "title": "White / 42",
                "description": {"plain": "White / Size 42"},
                "price": {"amount": 8900, "currency": "USD"},
            }
        ],
    },
    {
        "id": "prod-jacket",
        "title": "Rain Jacket",
        "brand": "Scoutelle",
        "description": {"plain": "Waterproof rain jacket"},
        "price_range": {
            "min": {"amount": 14500, "currency": "USD"},
            "max": {"amount": 14500, "currency": "USD"},
        },
        "variants": [
            {
                "id": "sku-jacket-m",
                "title": "Black / M",
                "description": {"plain": "Black / Size M"},
                "price": {"amount": 14500, "currency": "USD"},
            }
        ],
    },
)


class FakeCatalogPort:
    """In-memory `CatalogPort` backed by a static product dictionary."""

    def __init__(self, products: tuple[dict[str, Any], ...] = DEFAULT_DEMO_PRODUCTS) -> None:
        self._products = {str(p["id"]): dict(p) for p in products}
        self._sku_prices: dict[str, tuple[str, int]] = {}
        for p in products:
            for v in p.get("variants") or ():
                if isinstance(v, dict) and v.get("id"):
                    raw_price = v.get("price")
                    amount = raw_price.get("amount") if isinstance(raw_price, dict) else raw_price
                    if isinstance(amount, int):
                        self._sku_prices[str(v["id"])] = (
                            str(v.get("title") or p["title"]),
                            amount,
                        )

    def price_for_sku(self, sku_id: str) -> tuple[str, int]:
        """Return `(title, minor_unit_price)` for `sku_id`."""
        if sku_id not in self._sku_prices:
            raise UCPError("Unknown SKU", code=400, reason="unknown_sku")
        return self._sku_prices[sku_id]

    async def search(self, query: dict[str, Any], ctx: RequestContext) -> dict[str, Any]:
        """Search demo products by title or brand substring."""
        del ctx
        q = str(query.get("query") or "").strip().lower()
        matches = [
            p
            for p in self._products.values()
            if not q or q in str(p.get("title", "")).lower() or q in str(p.get("brand", "")).lower()
        ]
        return {"products": matches}

    async def lookup(self, ids: list[str], ctx: RequestContext) -> dict[str, Any]:
        """Return matching products for `ids`."""
        del ctx
        return {"products": [self._products[i] for i in ids if i in self._products]}

    async def get_product(self, product_id: str, ctx: RequestContext) -> dict[str, Any]:
        """Return one product or raise `UCPError` 404."""
        del ctx
        prod = self._products.get(product_id)
        if prod is None:
            raise UCPError(f"Product {product_id!r} not found", code=404, reason="not_found")
        return {"product": prod}


def _build_priced_lines(
    catalog: FakeCatalogPort, raw_lines: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], int]:
    lines: list[dict[str, Any]] = []
    subtotal = 0
    for idx, line in enumerate(raw_lines):
        raw_item = line.get("item")
        item_obj: dict[str, Any] = raw_item if isinstance(raw_item, dict) else {}
        sku = str(item_obj.get("id") or line.get("sku_id") or "")
        qty = line.get("quantity", 1)
        if type(qty) is not int or qty <= 0:
            raise UCPError("Invalid quantity", code=400)
        title, unit_price = catalog.price_for_sku(sku)
        subtotal += unit_price * qty
        lines.append(
            {
                "id": f"li-{idx + 1}",
                "item": {"id": sku, "title": title, "price": unit_price},
                "quantity": qty,
                "totals": [{"type": "total", "amount": unit_price * qty}],
            }
        )
    return lines, subtotal


def _build_session_snapshot(
    catalog: FakeCatalogPort,
    obj_id: str,
    raw_lines: list[dict[str, Any]],
    status: str,
    *,
    is_checkout: bool = False,
) -> dict[str, Any]:
    lines, subtotal = _build_priced_lines(catalog, raw_lines)
    ucp_meta: dict[str, Any] = {"version": "2026-08-25"}
    if is_checkout:
        ucp_meta["payment_handlers"] = {}
    doc: dict[str, Any] = {
        "ucp": ucp_meta,
        "id": obj_id,
        "status": status,
        "currency": "USD",
        "line_items": lines,
        "totals": [
            {"type": "subtotal", "amount": subtotal},
            {"type": "total", "amount": subtotal},
        ],
    }
    if is_checkout:
        doc["links"] = []
    return doc


class FakeCartPort:
    """In-memory `CartPort`."""

    def __init__(self, catalog: FakeCatalogPort | None = None) -> None:
        self._catalog = catalog or FakeCatalogPort()
        self._owners: dict[str, tuple[str, str]] = {}
        self._carts: dict[str, dict[str, Any]] = {}

    async def create(self, data: dict[str, Any], ctx: RequestContext) -> dict[str, Any]:
        """Create a new active in-memory cart."""
        cid = new_id("cart_")
        cart = _build_session_snapshot(
            self._catalog, cid, list(data.get("line_items") or []), "active"
        )
        self._owners[cid] = ctx.principal
        self._carts[cid] = deepcopy(cart)
        return deepcopy(cart)

    async def get(self, cart_id: str, ctx: RequestContext) -> dict[str, Any]:
        """Fetch a cart by ID or raise `UCPError` 404."""
        if self._owners.get(cart_id) != ctx.principal:
            raise AuthorizationError("Cart access denied")
        cart = self._carts.get(cart_id)
        if cart is None:
            raise UCPError(f"Cart {cart_id!r} not found", code=404, reason="not_found")
        return deepcopy(cart)

    async def update(
        self, cart_id: str, data: dict[str, Any], ctx: RequestContext
    ) -> dict[str, Any]:
        """Update cart line items and recompute totals."""
        existing = await self.get(cart_id, ctx)
        if existing["status"] != "active":
            raise ConflictError("Cart canceled")
        raw_lines = data.get("line_items")
        if raw_lines is None:
            return existing
        updated = _build_session_snapshot(
            self._catalog, cart_id, list(raw_lines), existing["status"]
        )
        self._carts[cart_id] = updated
        return deepcopy(updated)

    async def cancel(self, cart_id: str, ctx: RequestContext) -> dict[str, Any]:
        """Mark the cart canceled."""
        existing = await self.get(cart_id, ctx)
        canceled = {**existing, "status": "canceled"}
        self._carts[cart_id] = canceled
        return deepcopy(canceled)


class FakeCheckoutPort:
    """In-memory `CheckoutPort` where totals are computed exclusively from catalog prices."""

    def __init__(self, catalog: FakeCatalogPort | None = None) -> None:
        self._catalog = catalog or FakeCatalogPort()
        self._sessions: dict[str, CheckoutRecord] = {}

    def mutate_total_for_test(self, checkout_id: str, new_total_minor: int) -> None:
        """Test helper simulating a merchant-side price change after approval."""
        chk = self._sessions[checkout_id].snapshot
        chk["totals"] = [
            {"type": "subtotal", "amount": new_total_minor},
            {"type": "total", "amount": new_total_minor},
        ]

    async def price(
        self, data: dict[str, Any], ctx: RequestContext, previous: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """Price `data` over `previous` against the fake catalog."""
        merged = {**(previous or {}), **data}
        lines = merged.get("line_items") or []
        snapshot = _build_session_snapshot(
            self._catalog,
            merged.get("id") or new_id("chk_"),
            lines,
            "ready_for_complete" if lines else "incomplete",
            is_checkout=True,
        )
        return {**snapshot, **{k: merged[k] for k in ("buyer", "fulfillment") if k in merged}}

    async def load(self, checkout_id: str, ctx: RequestContext | None) -> CheckoutRecord:
        """Load a record owned by `ctx.principal` (any owner when `ctx` is None)."""
        record = self._sessions.get(checkout_id)
        if not record or (ctx and record.owner.principal != ctx.principal):
            raise AuthorizationError("Checkout access denied")
        return deepcopy(record)

    async def save(self, record: CheckoutRecord, *, expected_version: int | None) -> None:
        """Insert or compare-and-swap a record by owner and version."""
        cid = record.snapshot["id"]
        old = self._sessions.get(cid)
        if (old is None and expected_version is not None) or (
            old
            and (
                old.owner.principal != record.owner.principal
                or old.snapshot["version"] != expected_version
            )
        ):
            raise ConflictError("Checkout version mismatch", reason="version_conflict")
        self._sessions[cid] = deepcopy(record)


class FakeOrderPort:
    """In-memory `OrderPort` scoping every order to the principal that placed it."""

    def __init__(
        self,
        orders: dict[str, dict[str, Any]] | None = None,
        *,
        owner: RequestContext | None = None,
    ) -> None:
        if orders and owner is None:
            raise ValueError("Seed orders require an owner")
        self._orders = {
            (owner.principal, k): deepcopy(v) for k, v in (orders or {}).items() if owner
        }

    def permalink(self, order_id: str, ctx: RequestContext) -> str:
        """The demo shop URL of an order."""
        return f"https://shop.example/orders/{order_id}"

    async def put(self, order: dict[str, Any], ctx: RequestContext) -> None:
        """Store an order once per principal (later writes are ignored)."""
        self._orders.setdefault((ctx.principal, order["id"]), deepcopy(order))

    async def get(self, order_id: str, ctx: RequestContext) -> dict[str, Any]:
        """Fetch an order owned by `ctx.principal`, else raise 404."""
        order = self._orders.get((ctx.principal, order_id))
        if order is None:
            raise UCPError("Order not found", code=404, reason="not_found")
        return deepcopy(order)


class FakePaymentPort:
    """Configurable in-memory `PaymentPort` for normal, timeout, and reconciliation tests."""

    def __init__(
        self,
        *,
        mode: str = "authorized",
        clock: Clock | None = None,
    ) -> None:
        self._clock = clock or SystemClock()
        self.mode = mode
        self._records: dict[str, dict[str, Any]] = {}

    async def authorize(
        self, checkout: dict[str, Any], instrument: dict[str, Any], key: str
    ) -> dict[str, Any]:
        """Simulate payment authorization according to `self.mode`."""
        del checkout, instrument
        if key in self._records:
            return self._records[key]
        if self.mode == "timeout":
            self._records[key] = {"key": key, "status": "authorized"}
            raise TimeoutError("Payment gateway timed out")
        if self.mode == "pending":
            res = {"key": key, "status": "pending"}
            self._records[key] = res
            return res
        if self.mode == "fail":
            res = {"key": key, "status": "failed"}
            self._records[key] = res
            raise UCPError("Payment declined", code=402, reason="payment_declined")
        res = {"key": key, "status": "authorized"}
        self._records[key] = res
        return res

    async def status(self, key: str) -> dict[str, Any]:
        """Return stored authorization status for `key`."""
        return self._records.get(key, {"key": key, "status": "unknown"})


def create_fake_shop(
    *,
    with_payment: bool = True,
    handoff_base_url: str | None = None,
    payment_mode: str = "authorized",
    payment: PaymentPort | None = None,
    keys: Signer | None = None,
    extensions: Sequence[CheckoutExtension] = (),
) -> Shop:
    """Convenience factory returning a fully wired in-memory `Shop`.

    `payment`, `keys`, and `extensions` let extension packages (e.g. `ap2`) swap in their own
    payment port, merchant signer, and `CheckoutExtension`s.
    """
    catalog = FakeCatalogPort()
    if payment is None and with_payment:
        payment = FakePaymentPort(mode=payment_mode)
    return Shop(
        catalog=catalog,
        cart=FakeCartPort(catalog),
        checkout=FakeCheckoutPort(catalog),
        order=FakeOrderPort(),
        payment=payment if with_payment else None,
        keys=keys if keys is not None else LocalSigner.generate(kid="shop-key-1"),
        outbox=FakeOutboxStore(),
        extensions=extensions,
        handoff_base_url=handoff_base_url,
    )


def fake_payment(token: str = "tok", *, handler_id: str = "fake_handler") -> dict[str, Any]:  # noqa: S107
    """A UCP 2026-08-25 `payment` completion object with one selected tokenized instrument."""
    return {
        "instruments": [
            {
                "id": f"pi_{token}",
                "handler_id": handler_id,
                "type": "card",
                "selected": True,
                "credential": {"type": "PAYMENT_GATEWAY", "token": token},
            }
        ]
    }
