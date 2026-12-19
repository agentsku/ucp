"""Wire JSON: compact serialization and strict parsing of what stores send."""

from __future__ import annotations

import json
from typing import Any


def json_compact(value: Any) -> bytes:
    """Serialize `value` as compact UTF-8 JSON without whitespace."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
        "utf-8"
    )


MAX_DEPTH = 64
"""The deepest nesting `json_strict` accepts. UCP documents nest a handful of levels; the bound is
explicit so rejection doesn't depend on the interpreter's stack size."""


def _depth(value: Any) -> int:
    """How deeply `value` nests arrays and objects, measured without recursion."""
    deepest = 0
    pending: list[tuple[Any, int]] = [(value, 1)]
    while pending:
        node, level = pending.pop()
        if isinstance(node, dict):
            children: Any = node.values()
        elif isinstance(node, list):
            children = node
        else:
            continue
        deepest = max(deepest, level)
        if deepest > MAX_DEPTH:
            break
        pending.extend((child, level + 1) for child in children)
    return deepest


def json_strict(raw: bytes) -> Any:
    """Parse JSON, rejecting ambiguous documents: duplicate keys, NaN or Infinity, and nesting
    deeper than `MAX_DEPTH`. Raises ValueError."""

    def unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
        doc = dict(items)
        if len(doc) != len(items):
            raise ValueError("Duplicate key")
        return doc

    try:
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except RecursionError as exc:
        raise ValueError("JSON nesting too deep") from exc
    if _depth(parsed) > MAX_DEPTH:
        raise ValueError("JSON nesting too deep")
    json_compact(parsed)
    return parsed
