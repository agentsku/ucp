"""Server-side hexagonal ports (interfaces)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from ucp.core.context import RequestContext
from ucp.core.money import Money


class CatalogPort(Protocol):
    """Port for shop catalog operations."""

    async def search(self, query: dict[str, Any], ctx: RequestContext) -> dict[str, Any]:
        """Search catalog items matching `query`."""

    async def lookup(self, ids: list[str], ctx: RequestContext) -> dict[str, Any]:
        """Batch-lookup catalog items by product IDs."""

    async def get_product(self, product_id: str, ctx: RequestContext) -> dict[str, Any]:
        """Fetch a single catalog product by ID."""


class LocationPort(Protocol):
    """Read-only discovery of physical locations (`dev.ucp.common.location.*`)."""

    async def search(self, request: dict[str, Any], ctx: RequestContext) -> dict[str, Any]:
        """Search locations (`LocationSearchRequest` -> `LocationSearchResponse`)."""

    async def lookup(self, request: dict[str, Any], ctx: RequestContext) -> dict[str, Any]:
        """Look up locations by id (`LocationLookupRequest` -> `LocationLookupResponse`)."""


class AskPort(Protocol):
    """Strictly read-only Q&A (`dev.ucp.common.ask`): it answers; it never acts.

    `ctx.read_only` is always set. The adapter MUST NOT change the state of any resource
    exposed through another capability, whatever the question asks for.
    """

    async def ask(self, request: dict[str, Any], ctx: RequestContext) -> dict[str, Any]:
        """Answer an `AskRequest` with an `AskResponse`."""


class CartPort(Protocol):
    """Scope every cart read and mutation to ctx.principal, recorded at creation."""

    async def create(self, data: dict[str, Any], ctx: RequestContext) -> dict[str, Any]:
        """Create a shopping cart."""

    async def get(self, cart_id: str, ctx: RequestContext) -> dict[str, Any]:
        """Fetch an existing shopping cart by ID."""

    async def update(
        self, cart_id: str, data: dict[str, Any], ctx: RequestContext
    ) -> dict[str, Any]:
        """Replace or update a shopping cart."""

    async def cancel(self, cart_id: str, ctx: RequestContext) -> dict[str, Any]:
        """Cancel an active shopping cart."""


@dataclass(frozen=True, slots=True)
class CheckoutRecord:
    """Private repository state. Only snapshot is returned over the wire."""

    owner: RequestContext
    snapshot: dict[str, Any]
    approved_total: Money | None
    locked: frozenset[str] = frozenset()
    """Names of `CheckoutExtension`s that security-lock completion of this checkout."""
    seals: frozendict[str, str] = frozendict()
    """Private extension seals by extension name (e.g. a signed offer a payment extension keeps)."""
    payment_key: str | None = None
    pending_order: dict[str, Any] | None = None


class CheckoutPort(Protocol):
    """Store globally unique checkout IDs and private state together."""

    async def price(
        self, data: dict[str, Any], ctx: RequestContext, previous: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """Prepare an authoritative snapshot without committing it."""

    async def load(self, checkout_id: str, ctx: RequestContext | None) -> CheckoutRecord:
        """Filter by principal. None is reserved for internal reconciliation."""

    async def save(self, record: CheckoutRecord, *, expected_version: int | None) -> None:
        """Insert if absent (None), else atomically compare owner/version and replace or raise ConflictError."""


class OrderPort(Protocol):
    """Optional port for post-checkout order queries."""

    def permalink(self, order_id: str, ctx: RequestContext) -> str:
        """Return the merchant URL for the new order."""

    async def put(self, order: dict[str, Any], ctx: RequestContext) -> None:
        """Idempotently store an order scoped to ctx.principal."""

    async def get(self, order_id: str, ctx: RequestContext) -> dict[str, Any]:
        """Fetch only orders owned by ctx.principal."""


class PaymentPort(Protocol):
    """Port for payment authorization and status reconciliation."""

    async def authorize(
        self, checkout: dict[str, Any], instrument: dict[str, Any], key: str
    ) -> dict[str, Any]:
        """Authorize `checkout` with the buyer's selected `instrument` under reference `key`."""

    async def status(self, key: str) -> dict[str, Any]:
        """Query the payment provider status for idempotency reference `key`."""


@dataclass(frozen=True, slots=True)
class IdempotencyRecord:
    """Stored state (`in_progress` or `done`) for an idempotent state-changing operation."""

    caller: str
    operation: str
    key: str
    body_hash: bytes
    state: str
    response: dict[str, Any] | None
    expires_at: float
    lease: str = ""
    lease_until: float = 0


class IdempotencyStore(Protocol):
    """Atomic idempotency storage scoped by `(caller, operation, key)`."""

    async def reserve(
        self,
        *,
        caller: str,
        operation: str,
        key: str,
        body_hash: bytes,
        expires_at: float,
        lease: str = "",
    ) -> IdempotencyRecord | None:
        """Atomically reserve `(caller, operation, key)` or return any existing unexpired record."""

    async def release(self, *, caller: str, operation: str, key: str, lease: str) -> None:
        """Remove only an in-progress record owned by this lease."""

    async def complete(
        self,
        *,
        caller: str,
        operation: str,
        key: str,
        response: dict[str, Any],
        lease: str = "",
    ) -> None:
        """Mark a reserved idempotency key `done` and persist its response."""


@dataclass(frozen=True, slots=True)
class AuditEntry:
    """Append-only audit record capturing caller, operation, versions, totals, and outcome."""

    trace_id: str
    caller: str
    tenant_id: str
    operation: str
    protocol_version: str
    outcome: str
    total_minor: int | None = None
    currency: str | None = None
    error_code: str | None = None
    recorded_at: float = 0.0


class AuditStore(Protocol):
    """Append-only audit log sink."""

    async def record(self, entry: AuditEntry) -> None:
        """Append an audit entry."""


@dataclass(frozen=True, slots=True)
class OutboxEvent:
    """Transactional outbox entry for reliable webhook/event delivery."""

    event_id: str
    destination_url: str
    payload: dict[str, Any]
    created_at: float
    attempts: int = 0
    delivered: bool = False
    dead_letter: bool = False


class OutboxStore(Protocol):
    """Transactional outbox persistence port."""

    async def enqueue(self, event: OutboxEvent) -> None:
        """Idempotently insert by event_id, preserving prior delivery state."""

    async def pending(self, *, limit: int = 50) -> list[OutboxEvent]:
        """Return undelivered outbox events up to `limit`."""

    async def mark_failed(self, event_id: str, *, max_attempts: int) -> None:
        """Count a failed delivery and quarantine exhausted events."""

    async def mark_sent(self, event_id: str) -> None:
        """Mark `event_id` as delivered."""


class ProfileFetcher(Protocol):
    """Fetches and caches caller UCP profiles safely."""

    async def fetch(self, profile_url: str) -> dict[str, Any]:
        """Fetch and validate the caller's UCP profile JSON."""


class RateLimiter(Protocol):
    """Per-caller request rate limiter."""

    async def allow(self, key: str) -> bool:
        """Return True if a request for `key` is within rate limits."""


__all__ = [
    "AskPort",
    "AuditEntry",
    "AuditStore",
    "CartPort",
    "CatalogPort",
    "CheckoutPort",
    "CheckoutRecord",
    "IdempotencyRecord",
    "IdempotencyStore",
    "LocationPort",
    "OrderPort",
    "OutboxEvent",
    "OutboxStore",
    "PaymentPort",
    "ProfileFetcher",
    "RateLimiter",
]
