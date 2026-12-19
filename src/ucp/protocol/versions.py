"""UCP 2026-08-25 wire mapping over `ucp_sdk.models`."""

from __future__ import annotations

from html.parser import HTMLParser
from typing import Annotated, Any

from pydantic import Field, TypeAdapter, ValidationError
from ucp_sdk import models as ucp_models

from ucp.core.money import Money, normalize_currency
from ucp.core.types import UCPMessage, UCPPolicy
from ucp.core.wire import json_compact
from ucp.protocol.models import (
    Barcode,
    Cart,
    CatalogItem,
    Checkout,
    CheckoutLineItem,
    Order,
    OrderFulfillmentEvent,
    Rating,
    Variant,
)

DEFAULT_UCP_VERSION = "2026-08-25"
SHOPPING_SERVICE = "dev.ucp.shopping"
COMMON_SERVICE = "dev.ucp.common"

_MESSAGE = TypeAdapter(ucp_models.Message)
_POLICY = TypeAdapter(ucp_models.Policy)
_PRODUCT = TypeAdapter(
    Annotated[
        ucp_models.FulfillmentDetailProduct
        | ucp_models.DetailProduct
        | ucp_models.FulfillmentProduct
        | ucp_models.Product,
        Field(union_mode="left_to_right"),
    ]
)
_SIGNED_TOTAL_TYPES = frozenset({"discount", "items_discount"})
_IGNORED_HTML_TAGS = frozenset({"script", "style"})


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in _IGNORED_HTML_TAGS:
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in _IGNORED_HTML_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self.parts.append(data)


def _plain_text(raw: Any) -> str:
    if raw is None:
        return ""
    if isinstance(raw, ucp_models.Description):
        raw = raw.plain or raw.html or raw.markdown or ""
    text = str(raw)
    if "<" in text:
        parser = _TextExtractor()
        parser.feed(text)
        parser.close()
        text = " ".join(parser.parts)
    return " ".join(text.split())


def _images(media: Any) -> tuple[str, ...]:
    """The https image URLs among `media`, in order, each once."""
    if not isinstance(media, list):
        return ()
    urls = (
        str(url)
        for item in media
        if getattr(item, "type", None) in (None, "image")
        and (url := getattr(item, "url", None))
        and str(url).startswith("https://")
    )
    return tuple(dict.fromkeys(urls))


def _first_image(media: Any) -> str | None:
    """The first https image URL among `media`, if any."""
    images = _images(media)
    return images[0] if images else None


def _rating(raw: Any) -> Rating | None:
    """A wire rating as a `Rating`, or None when there is none."""
    if raw is None:
        return None
    return Rating(
        value=raw.value,
        scale_min=raw.scale_min if raw.scale_min is not None else 1.0,
        scale_max=raw.scale_max,
        count=raw.count,
    )


def parse_wire_money(raw: Any, default_currency: str = "USD") -> Money | None:
    """Parse `ucp_sdk` Price / minor-unit int / explicit money dict into `Money`."""
    if isinstance(raw, Money):
        return raw
    if isinstance(raw, ucp_models.Price):
        return Money(amount_minor=raw.amount, currency=normalize_currency(raw.currency))
    if isinstance(raw, dict):
        default_currency = str(raw.get("currency") or default_currency)
        if "amount_minor" in raw:
            return Money(
                amount_minor=raw["amount_minor"], currency=normalize_currency(default_currency)
            )
        raw = raw.get("amount")
    if raw is None or isinstance(raw, bool):
        return None
    currency = normalize_currency(default_currency)
    if isinstance(raw, int):
        return Money(amount_minor=raw, currency=currency) if raw >= 0 else None
    return None


def normalize_totals(
    raw: dict[str, Any], currency: str, ucp_totals: Any = None
) -> dict[str, Money]:
    """Normalize UCP 2026-08-25 totals list into a `type -> Money` map."""
    if ucp_totals is not None:
        pairs: list[tuple[str, Any]] = [(t.type, t.amount) for t in ucp_totals]
    elif isinstance(raw_t := raw.get("totals"), list):
        pairs = [
            (str(t["type"]), t.get("amount"))
            for t in raw_t
            if isinstance(t, dict) and isinstance(t.get("type"), str)
        ]
    else:
        pairs = []

    out: dict[str, Money] = {}
    for kind, amount in pairs:
        if kind in out:
            raise ValueError("Duplicate checkout total type")
        if kind in _SIGNED_TOTAL_TYPES and isinstance(amount, int) and amount < 0:
            amount = -amount
        if (money := parse_wire_money(amount, currency)) is not None:
            out[kind] = money
    return out


def _map_options(options: Any, title: str) -> dict[str, str]:
    result: dict[str, str] = {}
    if isinstance(options, list):
        for entry in options:
            name = str(getattr(entry, "name", "") or "").strip().lower()
            val = str(getattr(entry, "label", None) or getattr(entry, "value", "") or "").strip()
            if name and val:
                result[name] = val
    if not result and title:
        parts = [p.strip() for p in title.split(" / ") if p.strip()]
        if len(parts) == 2:
            result["color"], result["size"] = parts
        elif len(parts) == 1 and parts[0].lower() != "default title":
            result["size"] = parts[0]
    return result


def _map_line_items(ucp_items: Any, currency: str) -> tuple[CheckoutLineItem, ...]:
    out: list[CheckoutLineItem] = []
    for li in ucp_items:
        qty = (
            li.quantity.total
            if isinstance(li.quantity, ucp_models.OrderLineItemQuantity)
            else li.quantity
        )
        if qty >= 1:
            out.append(
                CheckoutLineItem(
                    id=li.id,
                    sku_id=li.item.id,
                    quantity=qty,
                    title=_plain_text(li.item.title),
                    unit_price=parse_wire_money(li.item.price, currency),
                )
            )
    return tuple(out)


def parse_messages(raw: Any) -> tuple[UCPMessage, ...]:
    """Parse UCP 2026-08-25 business-outcome messages using `ucp_sdk.models`."""
    if not isinstance(raw, list):
        return ()
    out: list[UCPMessage] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        try:
            m = _MESSAGE.validate_python(item)
        except ValidationError:
            if (loose := _loose_message(item)) is not None:
                out.append(loose)
            continue
        out.append(
            UCPMessage(
                severity=m.type,
                code=str(m.code or ""),
                message=m.content.strip(),
                path=m.path,
                recoverability=m.severity if isinstance(m, ucp_models.MessageError) else None,
            )
        )
    return tuple(out)


def _loose_message(item: dict[str, Any]) -> UCPMessage | None:
    """A message the official model rejects but whose meaning is clear: stores such as Shopify
    send `{"code": "not_found", "content": ...}` without a `type`. Kept as info."""
    code, content = item.get("code"), item.get("content")
    if not isinstance(code, str) or not isinstance(content, str) or not content.strip():
        return None
    return UCPMessage(severity="info", code=code, message=content.strip())


def parse_policies(raw: Any) -> tuple[UCPPolicy, ...]:
    """Parse UCP 2026-08-25 `policies` using `ucp_sdk.models`. A policy is kept when it is valid
    and has a plain or markdown description; one with only HTML is dropped, since agents present
    policies as text."""
    if not isinstance(raw, list):
        return ()
    out: list[UCPPolicy] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        try:
            policy = _POLICY.validate_python(item)
        except ValidationError:
            continue
        text = (policy.description.plain or policy.description.markdown or "").strip()
        if not text:
            continue
        out.append(
            UCPPolicy(
                type=str(policy.type),
                description=text,
                url=str(policy.url) if policy.url else None,
                applies_to=tuple(policy.applies_to or ()),
            )
        )
    return tuple(out)


def _input_ids(raw: Any) -> tuple[str, ...]:
    """The request ids a lookup variant's `inputs` correlate it with.

    Lookup variants are typed `InputCorrelation` objects only when the product validates as a
    lookup model; a product read through the plain `Product` model keeps `inputs` as extra wire
    data, a list of dicts. Both shapes are read, so a spec-compliant lookup response parses.
    """
    if not isinstance(raw, list | tuple):
        return ()
    ids = (ref.get("id") if isinstance(ref, dict) else getattr(ref, "id", None) for ref in raw)
    return tuple(i for i in ids if isinstance(i, str) and i)


def _brand(raw: dict[str, Any]) -> str:
    """The product's `brand`, else its `vendor` (Shopify's field), when sent as a string."""
    for key in ("brand", "vendor"):
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            return _plain_text(value)
    return ""


def _wire_money(raw: Any) -> dict[str, Any] | None:
    """`raw` when it is a wire price: a non-negative integer amount (booleans are not amounts)
    and a currency `normalize_currency` accepts."""
    if not isinstance(raw, dict):
        return None
    amount, currency = raw.get("amount"), raw.get("currency")
    if type(amount) is not int or amount < 0 or not isinstance(currency, str):
        return None
    try:
        normalize_currency(currency)
    except ValueError:
        return None
    return raw


def _fill(entry: dict[str, Any], **defaults: Any) -> None:
    """Set each default where `entry` lacks the field or has it null (stores send both)."""
    for key, value in defaults.items():
        if entry.get(key) is None:
            entry[key] = value


def _normalize_variant(raw: Any) -> dict[str, Any] | None:
    """A variant in the shape the official model validates, or None when it has no id or price.

    Stores send sparse variants (Shopify omits titles and descriptions), so missing text fields
    are filled. A list price that isn't a valid price in the variant's currency is dropped rather
    than discarding the variant, and an `availability` that isn't an object is removed, which
    `_map_ucp_variant` reads as not in stock.
    """
    if not isinstance(raw, dict) or not raw.get("id"):
        return None
    price = _wire_money(raw.get("price"))
    if price is None:
        return None
    entry: dict[str, Any] = {**raw}
    _fill(entry, title="", description={})
    list_price = _wire_money(entry.get("list_price"))
    if list_price is None or list_price["currency"] != price["currency"]:
        entry.pop("list_price", None)
    if not isinstance(entry.get("availability"), dict):
        entry.pop("availability", None)
    return entry


def _normalize_product(raw: dict[str, Any]) -> dict[str, Any] | None:
    """A product in the shape the official model validates, or None without a usable variant.

    Missing ids, titles and descriptions are filled (the id from the handle), unusable variants
    are skipped, and a missing or invalid `price_range` is computed from the variants' prices.
    """
    raw_variants = raw.get("variants")
    if not isinstance(raw_variants, list):
        return None
    variants = [v for v in map(_normalize_variant, raw_variants) if v is not None]
    if not variants:
        return None
    product: dict[str, Any] = {**raw, "variants": variants}
    _fill(product, id=raw.get("handle") or "", title="", description={})
    price_range = product.get("price_range")
    if not (
        isinstance(price_range, dict)
        and _wire_money(price_range.get("min"))
        and _wire_money(price_range.get("max"))
    ):
        prices = [v["price"] for v in variants]
        product["price_range"] = {
            "min": min(prices, key=lambda p: p["amount"]),
            "max": max(prices, key=lambda p: p["amount"]),
        }
    return product


def _requirements(raw: dict[str, Any]) -> tuple[bool, bool]:
    """Whether a variant ships, and whether it is sold only by subscription (a selling plan)."""
    requires = raw.get("requires")
    if not isinstance(requires, dict):
        return True, False
    return requires.get("shipping") is not False, requires.get("selling_plan") is True


def _map_ucp_variant(
    v: Any, raw: dict[str, Any], *, default_currency: str, parent_handle: str
) -> Variant | None:
    price = parse_wire_money(v.price, default_currency)
    if not v.id or price is None:
        return None
    title = _plain_text(v.title)
    avail = v.availability
    status = avail.status if avail is not None and isinstance(avail.status, str) else None
    requires_shipping, requires_selling_plan = _requirements(raw)
    return Variant(
        sku_id=v.id,
        title=title,
        handle=(v.handle or parent_handle).strip(),
        options=_map_options(v.options, title),
        price=price,
        compare_at=parse_wire_money(v.list_price, price.currency),
        in_stock=avail is not None and avail.available is True,
        availability=status or None,
        requires_shipping=requires_shipping,
        requires_selling_plan=requires_selling_plan,
        input_ids=_input_ids(getattr(v, "inputs", None)),
        image_url=_first_image(v.media),
        barcodes=tuple(Barcode(type=b.type, value=b.value) for b in v.barcodes or ()),
    )


def parse_catalog_item(raw: dict[str, Any], *, merchant_host: str) -> CatalogItem | None:
    """Map a UCP 2026-08-25 catalog product object to a normalized `CatalogItem`, or None when it
    has no variant that can be priced.

    Stores' sparse products are completed first (see `_normalize_product`); validation then runs
    in strict JSON mode: wire dates and URLs are accepted, coerced minor-unit amounts are not. A
    variant is in stock only when the store says so: `availability.available` must be true.
    """
    product = _normalize_product(raw)
    if product is None:
        return None
    try:
        p = _PRODUCT.validate_json(json_compact(product), strict=True)
    except ValidationError:
        return None
    currency = normalize_currency(str(raw.get("currency") or "USD"))
    handle = (p.handle or "").strip()
    variants = tuple(
        v
        for raw_v, wire_v in zip(p.variants, product["variants"], strict=True)
        if (v := _map_ucp_variant(raw_v, wire_v, default_currency=currency, parent_handle=handle))
        is not None
    )
    return CatalogItem(
        merchant_host=merchant_host,
        item_id=p.id,
        handle=handle,
        title=_plain_text(p.title),
        brand=_brand(raw),
        description=_plain_text(p.description),
        gift_card=raw.get("gift_card") is True,
        url=str(p.url) if p.url else None,
        image_url=_first_image(p.media),
        image_urls=_images(p.media),
        variants=variants,
        rating=_rating(p.rating),
        categories=tuple(c.value for c in p.categories or ()),
        tags=tuple(p.tags or ()),
        metadata=dict(metadata) if isinstance(metadata := raw.get("metadata"), dict) else {},
    )


def parse_cart(raw: dict[str, Any], *, merchant_host: str) -> Cart:
    """Map a UCP 2026-08-25 cart object to a normalized `Cart`, preserving `raw`."""
    ucp_cart = ucp_models.Cart.model_validate_json(json_compact(raw), strict=True)
    currency = normalize_currency(ucp_cart.currency)
    totals = normalize_totals(raw, currency, ucp_cart.totals)
    return Cart(
        id=ucp_cart.id,
        merchant_host=merchant_host,
        status=str(raw.get("status") or "active"),
        currency=currency,
        line_items=_map_line_items(ucp_cart.line_items, currency),
        subtotal=totals.get("subtotal"),
        total=totals.get("total"),
        expires_at=ucp_cart.expires_at.isoformat() if ucp_cart.expires_at else None,
        continue_url=str(ucp_cart.continue_url) if ucp_cart.continue_url else None,
        raw=raw,
    )


def parse_checkout(raw: dict[str, Any], *, merchant_host: str) -> Checkout:
    """Map a UCP 2026-08-25 checkout session to a normalized `Checkout`, preserving `raw`."""
    ucp_chk = ucp_models.Checkout.model_validate_json(json_compact(raw), strict=True)
    currency = normalize_currency(ucp_chk.currency)
    totals = normalize_totals(raw, currency, ucp_chk.totals)
    buyer_raw = raw.get("buyer")
    fulfillment_raw = raw.get("fulfillment")
    return Checkout(
        id=ucp_chk.id,
        merchant_host=merchant_host,
        status=ucp_chk.status,
        currency=currency,
        line_items=_map_line_items(ucp_chk.line_items, currency),
        subtotal=totals.get("subtotal"),
        discount=totals.get("discount") or totals.get("items_discount"),
        shipping=totals.get("fulfillment") or totals.get("shipping"),
        tax=totals.get("tax"),
        fee=totals.get("fee"),
        total=totals.get("total"),
        continue_url=str(ucp_chk.continue_url) if ucp_chk.continue_url else None,
        expires_at=ucp_chk.expires_at.isoformat() if ucp_chk.expires_at else None,
        buyer=buyer_raw if isinstance(buyer_raw, dict) else None,
        fulfillment=fulfillment_raw if isinstance(fulfillment_raw, dict) else None,
        policies=_dicts(raw.get("policies")),
        actions=_dict(raw.get("actions")),
        links=_dicts(raw.get("links")),
        payment=_dict(raw.get("payment")),
        order=_dict(raw.get("order")),
        cart_id=ucp_chk.cart_id,
        version=raw.get("version"),
        raw=raw,
    )


def _dict(value: Any) -> dict[str, Any] | None:
    return value if isinstance(value, dict) else None


def _dicts(value: Any) -> tuple[dict[str, Any], ...]:
    return tuple(v for v in value if isinstance(v, dict)) if isinstance(value, list) else ()


def parse_order(raw: dict[str, Any], *, merchant_host: str) -> Order:
    """Map a UCP 2026-08-25 order object to a normalized `Order`, preserving `raw`."""
    ucp_order = ucp_models.Order.model_validate_json(json_compact(raw), strict=True)
    currency = normalize_currency(ucp_order.currency)
    totals = normalize_totals(raw, currency, ucp_order.totals)
    events = tuple(
        OrderFulfillmentEvent(
            event_id=ev.id,
            status=ev.type,
            carrier=ev.carrier or "",
            tracking_number=ev.tracking_number or "",
            tracking_url=str(ev.tracking_url) if ev.tracking_url else None,
            description=ev.description or "",
            occurred_at=ev.occurred_at.isoformat(),
        )
        for ev in (ucp_order.fulfillment.events or ())
    )
    return Order(
        id=ucp_order.id,
        merchant_host=merchant_host,
        checkout_id=ucp_order.checkout_id,
        permalink_url=str(ucp_order.permalink_url),
        status=raw.get("status") or None,
        currency=currency,
        line_items=_map_line_items(ucp_order.line_items, currency),
        total=totals.get("total"),
        fulfillment_events=events,
        raw=raw,
    )
