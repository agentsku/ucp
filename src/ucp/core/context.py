"""Explicit per-request context passed through the pipeline and ports."""

from __future__ import annotations

from dataclasses import dataclass, replace

from ucp.core.ids import new_trace_id


@dataclass(frozen=True, slots=True)
class RequestContext:
    """Verified caller identity, negotiated capabilities, tenant, locale, and trace ID."""

    caller_profile_url: str
    caller_key_id: str | None = None
    protocol_version: str = "2026-08-25"
    negotiated_capabilities: frozendict[str, str] = frozendict()
    tenant_id: str = "default"
    locale: str = "en-US"
    trace_id: str = ""

    webhook_url: str | None = None
    read_only: bool = False
    """Set for operations that must not change state (Ask, Location); adapters must honor it."""

    def supports(self, capability: str) -> bool:
        """True if `capability` was negotiated with the caller for this request."""
        return capability in self.negotiated_capabilities

    @property
    def principal(self) -> tuple[str, str]:
        """The owner key `(tenant_id, caller_profile_url)` that scopes carts, checkouts and orders."""
        return self.tenant_id, self.caller_profile_url

    def with_trace(self, trace_id: str | None = None) -> RequestContext:
        """Return a copy guaranteed to carry a non-empty trace ID."""
        if self.trace_id and trace_id is None:
            return self
        return replace(self, trace_id=trace_id or new_trace_id())
