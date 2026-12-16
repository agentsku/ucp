"""Open/Closed agent-side extension hook for `UCPClient`.

A `ClientExtension` declares a capability in the agent profile and verifies every response
to an operation it cares about against the merchant's published `keys[]` (for example the
AP2 `ap2.merchant_authorization` check shipped by the separate `ap2` package). Raising
`UCPError(reason="key_not_found")` makes the client refresh `/.well-known/ucp` once and retry.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class ClientExtension(Protocol):
    """Agent-side UCP extension negotiated and enforced by `UCPClient`."""

    @property
    def name(self) -> str:
        """Reverse-DNS capability the agent declares in its profile."""
        ...

    def verify_response(
        self,
        operation: str,
        raw: Mapping[str, Any],
        signing_keys: Sequence[Mapping[str, Any]],
    ) -> None:
        """Raise `UCPError` if the merchant response violates the extension."""
        ...


__all__ = ["ClientExtension"]
