"""Operation names, REST routes and mutation policy shared across bindings."""

from functools import cache
from typing import Any

from pydantic import BaseModel, TypeAdapter, ValidationError
from ucp_sdk.models import schemas as ucp_models

from ucp.core.errors import UCPError
from ucp.jose import json_compact

SERVER_OWNED_FIELDS = frozenset(
    {
        "id",
        "status",
        "totals",
        "order",
        "permalink_url",
        "continue_url",
        "expires_at",
        "messages",
        "links",
        "ucp",
    }
)
"""Top-level fields only the business sets; a request carrying any of them is rejected."""

SERVER_OWNED_LINE_FIELDS = frozenset({"totals"})
SERVER_OWNED_ITEM_FIELDS = frozenset({"price", "unit_price", "title", "image_url"})
"""Response-only line item / item fields: prices and descriptions come from the catalog, so a
client can never smuggle them in through the open request models."""


def _owned_nested(body: dict[str, Any]) -> bool:
    lines = body.get("line_items")
    for line in lines if isinstance(lines, list) else ():
        if not isinstance(line, dict):
            continue
        item = line.get("item")
        if SERVER_OWNED_LINE_FIELDS & line.keys() or (
            isinstance(item, dict) and SERVER_OWNED_ITEM_FIELDS & item.keys()
        ):
            return True
    return False


_PATCHES: dict[str, type[BaseModel]] = {
    "create_cart": ucp_models.CartCreateRequest,
    "update_cart": ucp_models.CartUpdateRequest,
    "create_checkout": ucp_models.CheckoutCreateRequest,
    "update_checkout": ucp_models.CheckoutUpdateRequest,
    "complete_checkout": ucp_models.CheckoutCompleteRequest,
}
"""Official UCP 2026-08-25 request models (PROTO-05). They are open (`additionalProperties`),
so extension fields such as discounts, attribution or loyalty pass through."""


@cache
def _field_adapter(operation: str, name: str) -> TypeAdapter[Any] | None:
    field = _PATCHES[operation].model_fields.get(name)
    return None if field is None else TypeAdapter(field.annotation or Any)


EXTENSIBLE_OPERATIONS = frozenset({"complete_checkout"})
"""Operations whose body may carry blocks owned by registered checkout extensions."""


def validate_patch(
    operation: str,
    payload: dict[str, Any],
    *,
    extension_fields: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Validate a mutation body before any adapter runs (PROTO-05).

    Each official field present is checked against its UCP 2026-08-25 type (line items need
    `item.id` and an integer `quantity`; payments need `instruments`). Partial updates are
    accepted. Unknown fields pass through as extensions; server-owned fields are rejected.

    On `complete_checkout`, top-level objects named in `extension_fields` pass through for
    the owning `CheckoutExtension` to validate; everywhere else they are server-owned.
    """
    body_key = ROUTES[operation][2]
    body = payload.get(body_key or "", {})
    blocks: dict[str, Any] = {}
    if operation in EXTENSIBLE_OPERATIONS and isinstance(body, dict):
        blocks = {k: v for k, v in body.items() if k in extension_fields}
        if any(not isinstance(v, dict) for v in blocks.values()):
            raise UCPError("Extension fields must be objects", code=400, reason="invalid_request")
        body = {k: v for k, v in body.items() if k not in blocks}
    if not isinstance(body, dict):
        raise UCPError("Request body must be an object", code=400, reason="invalid_request")
    version = body.get("version")
    if (
        (SERVER_OWNED_FIELDS | extension_fields) & body.keys()
        # `_`-prefixed fields are private server state; no UCP field starts with `_`.
        or any(isinstance(k, str) and k.startswith("_") for k in body)
        or _owned_nested(body)
        or (version is not None and (type(version) is not int or version < 1))
    ):
        raise UCPError("Invalid or server-owned fields", code=400, reason="invalid_request")
    for name, value in body.items():
        adapter = _field_adapter(operation, name)
        if adapter is None:
            continue  # an extension's field: the owning extension or port interprets it
        try:
            adapter.validate_json(json_compact(value), strict=True)  # `true` is no quantity
        except ValidationError as exc:
            raise UCPError(f"Invalid {name!r} field", code=400, reason="invalid_request") from exc
    return {**body, **blocks}


def input_schema(
    operation: str, *, extension_fields: frozenset[str] = frozenset()
) -> dict[str, Any]:
    body_key = ROUTES[operation][2]
    properties: dict[str, Any] = {"meta": {"type": "object"}}
    definitions = {}
    if body_key:
        properties[body_key] = (
            _PATCHES[operation].model_json_schema() if operation in _PATCHES else {"type": "object"}
        )
        definitions = properties[body_key].pop("$defs", {})
        if operation in EXTENSIBLE_OPERATIONS:
            for name in sorted(extension_fields):
                properties[body_key].setdefault("properties", {})[name] = {"type": "object"}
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
