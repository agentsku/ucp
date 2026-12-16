"""Operation names, REST routes and mutation policy shared across bindings."""

from typing import Annotated, Any, NotRequired, TypedDict

from pydantic import Field, TypeAdapter, ValidationError

from ucp.core.errors import UCPError

type Identifier = Annotated[str, Field(min_length=1)]
type Positive = Annotated[int, Field(gt=0)]


class _Item(TypedDict, closed=True):
    id: Identifier


class _Line(TypedDict, closed=True):
    item: _Item
    quantity: NotRequired[Positive]


class _SkuLine(TypedDict, closed=True):
    sku_id: Identifier
    quantity: NotRequired[Positive]


class _Cart(TypedDict, closed=True, total=False):
    line_items: list[_Line | _SkuLine]


class _Checkout(TypedDict, closed=True, total=False):
    line_items: list[_Line | _SkuLine]
    buyer: dict[str, Any]
    fulfillment: dict[str, Any]


class _Update(TypedDict, closed=True, total=False):
    line_items: list[_Line | _SkuLine]
    buyer: dict[str, Any]
    fulfillment: dict[str, Any]
    version: Positive


class _Completion(TypedDict, closed=True, total=False):
    version: Positive
    payment: dict[str, Any]


_PATCHES: dict[str, TypeAdapter[Any]] = {
    "create_cart": TypeAdapter(_Cart),
    "update_cart": TypeAdapter(_Cart),
    "create_checkout": TypeAdapter(_Checkout),
    "update_checkout": TypeAdapter(_Update),
    "complete_checkout": TypeAdapter(_Completion),
}


EXTENSIBLE_OPERATIONS = frozenset({"complete_checkout"})
"""Operations whose body may carry blocks owned by registered checkout extensions."""


def validate_patch(
    operation: str,
    payload: dict[str, Any],
    *,
    extension_fields: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Whitelist client fields, including nested line items, before calling any adapter.

    On `complete_checkout`, top-level objects named in `extension_fields` pass through for
    the owning `CheckoutExtension` to validate; everywhere else they are server-owned.
    """
    adapter = _PATCHES[operation]
    body_key = ROUTES[operation][2]
    body = payload.get(body_key or "", {})
    blocks: dict[str, Any] = {}
    if operation in EXTENSIBLE_OPERATIONS and isinstance(body, dict):
        blocks = {k: v for k, v in body.items() if k in extension_fields}
        if any(not isinstance(v, dict) for v in blocks.values()):
            raise UCPError("Extension fields must be objects", code=400, reason="invalid_request")
        body = {k: v for k, v in body.items() if k not in blocks}
    try:
        return {**adapter.validate_python(body, strict=True), **blocks}
    except ValidationError as exc:
        raise UCPError(
            "Invalid or server-owned fields", code=400, reason="invalid_request"
        ) from exc


def input_schema(
    operation: str, *, extension_fields: frozenset[str] = frozenset()
) -> dict[str, Any]:
    body_key = ROUTES[operation][2]
    properties: dict[str, Any] = {"meta": {"type": "object"}}
    definitions = {}
    if body_key:
        properties[body_key] = (
            _PATCHES[operation].json_schema() if operation in _PATCHES else {"type": "object"}
        )
        definitions = properties[body_key].pop("$defs", {})
        if operation in EXTENSIBLE_OPERATIONS:
            for name in sorted(extension_fields):
                properties[body_key]["properties"][name] = {"type": "object"}
    if operation in ID_REQUIRED:
        properties["id"] = {"type": "string", "minLength": 1}
    return {
        "type": "object",
        "properties": properties,
        "$defs": definitions,
        "required": ["id"] if operation in ID_REQUIRED else [],
    }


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
    }
)


IDEMPOTENT_OPERATIONS = frozenset(
    op for op in ROUTES if op.startswith(("create_", "update_", "cancel_", "complete_"))
)
ID_REQUIRED = frozenset(op for op, (_, path, _) in ROUTES.items() if "{id}" in path)
