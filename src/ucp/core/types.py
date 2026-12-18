"""Core Python 3.15+ value objects and protocol envelope primitives."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal

from pydantic import BaseModel

UNSET = sentinel("UNSET")


def freeze_mapping(data: Mapping[str, Any] | None) -> frozendict[str, Any]:
    """Recursively freeze a mapping into Python 3.15 built-in frozendict (PEP 814)."""

    def freeze(value: Any) -> Any:
        if isinstance(value, Mapping):
            return frozendict({str(k): freeze(v) for k, v in value.items()})
        if isinstance(value, (list, tuple)):
            return tuple(map(freeze, value))
        return value

    return freeze(data or {})


type MessageLevel = Literal["error", "warning", "info"]
type Recoverability = Literal[
    "recoverable",
    "requires_buyer_input",
    "requires_buyer_review",
    "unrecoverable",
]


class UCPMessage(BaseModel, frozen=True):
    """Structured UCP business-outcome message (distinct from transport/protocol errors).

    `severity` mirrors the UCP wire `type` (error/warning/info); `recoverability` mirrors the
    UCP wire `severity` (recoverable/requires_buyer_input/requires_buyer_review/unrecoverable).
    """

    severity: MessageLevel = "info"
    code: str = ""
    message: str
    path: str | None = None
    recoverability: Recoverability | None = None


class UCPPolicy(BaseModel, frozen=True):
    """A business rule about the items in a response (UCP `policies`), such as return or warranty
    terms. `type` is a reverse-DNS name (`dev.ucp.shopping.policy.return`,
    `dev.ucp.shopping.policy.warranty`, or the business's own); `description` is its plain or
    markdown summary; `applies_to` holds RFC 9535 JSONPath targets relative to the response root
    (e.g. `$.products[2]`), empty when it applies to the whole response."""

    type: str
    description: str
    url: str | None = None
    applies_to: tuple[str, ...] = ()


class Page(BaseModel, frozen=True):
    """Where a list response stands in its results (UCP `pagination`): pass `cursor` back to get
    the next page."""

    cursor: str | None = None
    has_next_page: bool = False
    total_count: int | None = None

    @classmethod
    def parse(cls, raw: object) -> Page | None:
        """The page described by a wire `pagination` object, or None when there is none or it
        is malformed. A cursor with no `has_next_page` is taken to lead somewhere."""
        if not isinstance(raw, Mapping):
            return None
        cursor = raw.get("cursor")
        cursor = cursor if isinstance(cursor, str) and cursor else None
        more = raw.get("has_next_page")
        total = raw.get("total_count")
        return cls(
            cursor=cursor,
            has_next_page=more if isinstance(more, bool) else cursor is not None,
            total_count=total if type(total) is int and total >= 0 else None,
        )


class UCPResponse[T](BaseModel, frozen=True):
    """Envelope separating UCP protocol metadata and business-outcome messages from payload data."""

    data: T
    version: str
    messages: tuple[UCPMessage, ...] = ()
    page: Page | None = None
    """Pagination of a list response (catalog search); None when the merchant sent none."""
    policies: tuple[UCPPolicy, ...] = ()
    """Business rules about the items in the response, such as return terms."""

    @property
    def has_errors(self) -> bool:
        """True if any message in the response has severity `error`."""
        return any(m.severity == "error" for m in self.messages)
