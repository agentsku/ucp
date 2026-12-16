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


class UCPResponse[T](BaseModel, frozen=True):
    """Envelope separating UCP protocol metadata and business-outcome messages from payload data."""

    data: T
    version: str
    messages: tuple[UCPMessage, ...] = ()

    @property
    def has_errors(self) -> bool:
        """True if any message in the response has severity `error`."""
        return any(m.severity == "error" for m in self.messages)
