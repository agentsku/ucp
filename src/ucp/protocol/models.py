"""Normalized UCP domain models (Catalog, Cart, Checkout, Order, Payment Handlers)."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from ucp.core.money import Money


class Barcode(BaseModel, frozen=True):
    """A variant's barcode: `type` is the standard (UPC, EAN, GTIN, ISBN, JAN...)."""

    type: str
    value: str


class Rating(BaseModel, frozen=True):
    """A product's aggregate rating on the business's scale, with how many ratings it averages."""

    value: float
    scale_min: float = 1.0
    scale_max: float
    count: int | None = None


class Variant(BaseModel, frozen=True):
    """A purchasable SKU/variant within a UCP catalog item."""

    sku_id: str
    title: str = ""
    handle: str = ""
    options: dict[str, str] = Field(default_factory=dict)
    price: Money
    compare_at: Money | None = None
    in_stock: bool = True
    availability: str | None = None
    """The store's availability status, e.g. `in_stock`, `backorder`, `preorder`, `out_of_stock`
    or `discontinued` (an open vocabulary); None when it gave none. `in_stock` says whether the
    variant can be bought at all, this says how: a preorder can be bought, but ships later."""
    requires_shipping: bool = True
    requires_selling_plan: bool = False
    input_ids: tuple[str, ...] = ()
    image_url: str | None = None
    barcodes: tuple[Barcode, ...] = ()
    """The variant's barcodes, for matching the same item across stores."""


class CatalogItem(BaseModel, frozen=True):
    """A normalized product returned by UCP catalog search or lookup.

    UCP has no brand field: `brand` is the product's top-level `brand`, else its `vendor`, when
    the business sends one as a string. `metadata` is the product's UCP `metadata` object as sent,
    where businesses put data UCP doesn't model (shipping estimates, research, landed cost).
    """

    merchant_host: str
    item_id: str
    handle: str = ""
    title: str
    brand: str = ""
    description: str = ""
    gift_card: bool = False
    url: str | None = None
    image_url: str | None = None
    image_urls: tuple[str, ...] = ()
    """Every https image of the product, in the business's order; `image_url` is the first."""
    variants: tuple[Variant, ...] = ()
    rating: Rating | None = None
    categories: tuple[str, ...] = ()
    """Category values, in the business's own or a named taxonomy."""
    tags: tuple[str, ...] = ()
    metadata: dict[str, Any] = Field(default_factory=dict)


class CheckoutLineItem(BaseModel, frozen=True):
    """A line item inside a UCP cart, checkout session, or order.

    `id` is the line item id; `sku_id` is the purchased item's id (`item.id` on the wire).
    """

    id: str = ""
    sku_id: str
    quantity: int = Field(ge=1)
    title: str = ""
    unit_price: Money | None = None


class Cart(BaseModel, frozen=True):
    """A UCP pre-checkout shopping cart."""

    id: str
    merchant_host: str
    status: str = "active"
    currency: str = "USD"
    line_items: tuple[CheckoutLineItem, ...] = ()
    subtotal: Money | None = None
    total: Money | None = None
    expires_at: str | None = None
    continue_url: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)


class PaymentHandler(BaseModel, frozen=True):
    """A merchant-advertised UCP payment handler (separated from buyer instruments)."""

    id: str
    name: str
    version: str
    spec: str | None = None
    config: dict[str, Any] = Field(default_factory=dict)


class Checkout(BaseModel, frozen=True):
    """A UCP checkout session snapshot."""

    id: str
    merchant_host: str
    status: str = "incomplete"
    currency: str = "USD"
    line_items: tuple[CheckoutLineItem, ...] = ()
    subtotal: Money | None = None
    discount: Money | None = None
    shipping: Money | None = None
    tax: Money | None = None
    fee: Money | None = None
    total: Money | None = None
    continue_url: str | None = None
    expires_at: str | None = None
    buyer: dict[str, Any] | None = None
    fulfillment: dict[str, Any] | None = None
    policies: tuple[dict[str, Any], ...] = ()
    """Business policies the buyer accepts by completing (returns, terms, ...)."""
    actions: dict[str, Any] | None = None
    """Pending actions the platform must process (e.g. a 3DS challenge)."""
    links: tuple[dict[str, Any], ...] = ()
    payment: dict[str, Any] | None = None
    order: dict[str, Any] | None = None
    """Order confirmation once `status` is `completed`."""
    cart_id: str | None = None
    version: int | None = None
    raw: dict[str, Any] = Field(default_factory=dict)

    @property
    def permalink_url(self) -> str | None:
        """The business URL of the confirmed order, when completed."""
        url = (self.order or {}).get("permalink_url")
        return url if isinstance(url, str) else None


class OrderFulfillmentEvent(BaseModel, frozen=True):
    """A shipping or fulfillment milestone attached to a UCP Order."""

    event_id: str = ""
    status: str
    carrier: str = ""
    tracking_number: str = ""
    tracking_url: str | None = None
    description: str = ""
    occurred_at: str | None = None


class Order(BaseModel, frozen=True):
    """A post-checkout UCP Order snapshot."""

    id: str
    merchant_host: str
    checkout_id: str | None = None
    permalink_url: str | None = None
    status: str | None = None
    currency: str = "USD"
    line_items: tuple[CheckoutLineItem, ...] = ()
    total: Money | None = None
    fulfillment_events: tuple[OrderFulfillmentEvent, ...] = ()
    raw: dict[str, Any] = Field(default_factory=dict)


class OrderWebhookEvent(BaseModel, frozen=True):
    """Verified merchant order lifecycle webhook payload."""

    event_id: str
    event_type: str
    merchant_host: str
    order: Order
    issued_at: str | None = None
