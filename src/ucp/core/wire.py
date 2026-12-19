"""Wire JSON: compact serialization and strict parsing of what stores send."""

from __future__ import annotations

import json
from typing import Any


def json_compact(value: Any) -> bytes:
    """Serialize `value` as compact UTF-8 JSON without whitespace."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
        "utf-8"
    )


def json_strict(raw: bytes) -> Any:
    """Parse JSON, rejecting ambiguous documents: duplicate keys, NaN or Infinity, and excessive
    nesting. Raises ValueError."""

    def unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
        doc = dict(items)
        if len(doc) != len(items):
            raise ValueError("Duplicate key")
        return doc

    try:
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
        json_compact(parsed)
        return parsed
    except RecursionError as exc:
        raise ValueError("JSON nesting too deep") from exc
