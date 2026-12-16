"""Safe interpolation of untrusted identifiers into URL paths (SEC-14)."""

from __future__ import annotations

from urllib.parse import quote

MAX_SEGMENT_LENGTH = 512


def safe_path_segment(value: object) -> str:
    """Percent-encode `value` as exactly one URL path segment, refusing traversal input.

    Identifiers often come from LLM tool arguments; a value such as
    `"../checkout-sessions/x/cancel?"` must never re-target a signed request on the merchant's
    origin. Rejects empty values, `.` and `..`, `/` and `\\`, NUL and other control
    characters, and over-long input; everything else is encoded with `safe=""`.
    """
    text = str(value)
    if (
        not text
        or text in (".", "..")
        or len(text) > MAX_SEGMENT_LENGTH
        or any(c in "/\\" or not c.isprintable() for c in text)
    ):
        raise ValueError("Unsafe URL path segment")
    return quote(text, safe="")
