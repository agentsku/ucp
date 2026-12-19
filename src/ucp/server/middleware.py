"""Composable request middleware: each security gate is one small, separately testable step.

A `Middleware` receives the per-request `Call` and the next `Handler` and returns the response
(or raises `UCPError`). `compose()` builds the onion; `RequestPipeline` assembles the default
chain and attaches optional parts (rate limiting, audit, idempotency) only when configured.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import http_sf
from pydantic import ValidationError

from ucp.core.clock import Clock
from ucp.core.context import RequestContext
from ucp.core.errors import (
    ConflictError,
    IllegalTransitionError,
    PayloadTooLargeError,
    RateLimitError,
    SignatureError,
    StoreUnavailableError,
    UCPError,
)
from ucp.core.ids import new_trace_id, sha256_bytes
from ucp.jose import JOSEError, jcs
from ucp.protocol.checkout import extract_checkout_total
from ucp.protocol.discovery import negotiate
from ucp.protocol.operations import (
    ID_REQUIRED,
    IDEMPOTENT_OPERATIONS,
    OPERATION_CAPABILITIES,
    ROUTES,
    validate_patch,
)
from ucp.protocol.policy import SafeHTTPSHostPolicy, clean_url, webhook_matches_caller
from ucp.protocol.signatures import (
    MUTATING_METHODS,
    ReplayCache,
    precheck_request,
    verify_request,
)
from ucp.protocol.versions import DEFAULT_UCP_VERSION
from ucp.server.ports import (
    AuditEntry,
    AuditStore,
    IdempotencyRecord,
    IdempotencyStore,
    ProfileFetcher,
    RateLimiter,
)

if TYPE_CHECKING:
    from ucp.server.shop import Shop

_log = logging.getLogger("ucp.server")
_WEBHOOK_POLICY = SafeHTTPSHostPolicy()


@dataclass(frozen=True, slots=True)
class PipelineRequest:
    """Transport-neutral inbound request fed into `RequestPipeline`."""

    operation: str
    method: str
    url: str
    headers: Mapping[str, str]
    raw_body: bytes
    payload: dict[str, Any]
    idempotency_key: str | None = None
    trace_id: str | None = None


@dataclass(frozen=True, slots=True)
class PipelineResponse:
    """Transport-neutral outbound response from `RequestPipeline`."""

    status_code: int
    body: dict[str, Any]
    headers: dict[str, str] = field(default_factory=dict)
    replayed: bool = False


@dataclass(slots=True)
class Call:
    """Mutable per-request state threaded through the middleware chain."""

    request: PipelineRequest
    trace_id: str
    ctx: RequestContext
    profile_url: str | None = None
    profile: dict[str, Any] | None = None
    """The caller's fetched UCP profile, or None when no `ProfileFetcher` is configured."""
    key_id: str | None = None

    @property
    def caller(self) -> str:
        """Authenticated-or-declared caller identity used for scoping (or `"anonymous"`)."""
        return self.profile_url or "anonymous"

    @property
    def has_signature(self) -> bool:
        """True when the request carries an RFC 9421 `Signature` header."""
        return any(k.lower() == "signature" for k in self.request.headers)

    @property
    def signed_body(self) -> bytes | None:
        """The body covered by the signature; `b""` on mutations is a real body (SEC-03)."""
        req = self.request
        has_digest = any(k.lower() == "content-digest" for k in req.headers)
        if req.method.upper() in MUTATING_METHODS or req.raw_body or has_digest:
            return req.raw_body
        return None


type Handler = Callable[[Call], Awaitable[PipelineResponse]]
type Middleware = Callable[[Call, Handler], Awaitable[PipelineResponse]]


def compose(middleware: Sequence[Middleware], endpoint: Handler) -> Handler:
    """Wrap `endpoint` so `middleware[0]` runs first and `middleware[-1]` runs last."""
    handler = endpoint
    for mw in reversed(middleware):
        handler = _bind(mw, handler)
    return handler


def _bind(mw: Middleware, nxt: Handler) -> Handler:
    async def handler(call: Call) -> PipelineResponse:
        return await mw(call, nxt)

    return handler


def extract_agent_profile_url(
    headers: Mapping[str, str], payload: Mapping[str, Any] | None = None
) -> str | None:
    """Extract agent profile URL from `UCP-Agent` header or MCP `meta["ucp-agent"]`."""
    meta = (payload or {}).get("meta", {})
    agent = meta.get("ucp-agent", {}) if isinstance(meta, dict) else {}
    declared = agent.get("profile") if isinstance(agent, dict) else None
    raw = next((v for k, v in headers.items() if k.lower() == "ucp-agent"), None)
    if raw is not None:
        try:
            fields: Any = http_sf.parse(raw.encode("ascii"), tltype="dictionary")
            profile = fields["profile"][0]
        except (ValueError, KeyError, TypeError, http_sf.StructuredFieldError) as exc:
            raise UCPError("Malformed UCP-Agent", code=400) from exc
        if declared is not None and declared != profile:
            raise UCPError("Conflicting UCP-Agent identities", code=400)
        declared = profile
    if declared is None:
        return None
    if not isinstance(declared, str):
        raise UCPError("Invalid UCP-Agent", code=400)
    clean_url(declared)
    return declared


def audit(store: AuditStore, clock: Clock) -> Middleware:
    """Record one `AuditEntry` per request, whatever the outcome; audit failures never leak."""

    async def middleware(call: Call, nxt: Handler) -> PipelineResponse:
        outcome, error_code, body = "ok", None, {}
        try:
            response = await nxt(call)
            outcome, body = ("replay" if response.replayed else "ok"), response.body
            return response
        except UCPError as exc:
            outcome, error_code = "error", exc.reason or "ucp_error"
            raise
        finally:
            op = call.request.operation
            total = extract_checkout_total(body) if op.endswith("_checkout") else None
            try:
                await store.record(
                    AuditEntry(
                        trace_id=call.trace_id,
                        caller=call.caller,
                        tenant_id=call.ctx.tenant_id,
                        operation=op,
                        protocol_version=call.ctx.protocol_version,
                        outcome=outcome,
                        total_minor=total.amount_minor if total else None,
                        currency=total.currency if total else None,
                        error_code=error_code,
                        recorded_at=clock.utc_now().timestamp(),
                    )
                )
            except Exception:
                _log.exception("Failed to write audit entry")

    return middleware


async def normalize_errors(call: Call, nxt: Handler) -> PipelineResponse:
    """Map every failure to a `UCPError`; unexpected exceptions become a generic 500."""
    try:
        return await nxt(call)
    except UCPError:
        raise
    except IllegalTransitionError as exc:
        raise ConflictError("Invalid checkout transition", reason="invalid_transition") from exc
    except (ValidationError, JOSEError) as exc:
        raise UCPError("Invalid request", code=400, reason="invalid_request") from exc
    except Exception as exc:
        _log.exception("Operation failed")
        raise UCPError("Internal server error", code=500, reason="internal_error") from exc


def limit_body(max_bytes: int) -> Middleware:
    """Reject bodies larger than `max_bytes` (transports also stream-limit before this)."""

    async def middleware(call: Call, nxt: Handler) -> PipelineResponse:
        if len(call.request.raw_body) > max_bytes:
            raise PayloadTooLargeError(f"Request body exceeds {max_bytes} bytes")
        return await nxt(call)

    return middleware


def identify_caller(*, required: bool) -> Middleware:
    """Read the caller's declared profile URL from `UCP-Agent` (or MCP `meta`)."""

    async def middleware(call: Call, nxt: Handler) -> PipelineResponse:
        call.profile_url = extract_agent_profile_url(call.request.headers, call.request.payload)
        if call.profile_url is None and required:
            raise UCPError(
                "Missing caller UCP-Agent profile URL", code=401, reason="agent_identity_missing"
            )
        return await nxt(call)

    return middleware


def rate_limit(limiter: RateLimiter) -> Middleware:
    """Per-caller request budget (attached only when a `RateLimiter` is configured).

    The budget is keyed by the caller's profile host (SEC-02), so rotating profile paths cannot
    mint fresh buckets.
    """

    async def middleware(call: Call, nxt: Handler) -> PipelineResponse:
        host = urlsplit(call.profile_url).hostname if call.profile_url else None
        if not await limiter.allow(host or call.caller):
            raise RateLimitError()
        return await nxt(call)

    return middleware


def precheck_signature(*, required: bool, clock: Clock, require_nonce: bool) -> Middleware:
    """SEC-11: reject missing, stale or under-covered signatures *before* any profile fetch.

    Without this an unauthenticated request with an expired `Signature-Input` would still make
    the server fetch an attacker-chosen profile URL.
    """

    async def middleware(call: Call, nxt: Handler) -> PipelineResponse:
        if not call.has_signature:
            if required:
                raise SignatureError("Missing signature", code=401, reason="signature_missing")
            return await nxt(call)
        try:
            precheck_request(
                url=call.request.url,
                headers=call.request.headers,
                body=call.signed_body,
                now=clock.utc_now().timestamp(),
                require_nonce=require_nonce,
            )
        except SignatureError as exc:
            raise SignatureError(str(exc), code=401, reason=exc.reason) from exc
        return await nxt(call)

    return middleware


def fetch_profile(fetcher: ProfileFetcher) -> Middleware:
    """Load the caller's UCP profile (keys and capabilities) through the SSRF-safe fetcher."""

    async def middleware(call: Call, nxt: Handler) -> PipelineResponse:
        if call.profile_url is not None:
            call.profile = await fetcher.fetch(call.profile_url)
        return await nxt(call)

    return middleware


def authenticate(*, required: bool, clock: Clock, replay_cache: ReplayCache | None) -> Middleware:
    """Verify the RFC 9421 signature against the caller profile's `keys[]`."""

    async def middleware(call: Call, nxt: Handler) -> PipelineResponse:
        if not required and not call.has_signature:
            return await nxt(call)
        keys = (call.profile or {}).get("keys") or []
        if not isinstance(keys, list) or not keys:
            raise SignatureError(
                "Caller profile has no signing keys", code=401, reason="key_not_found"
            )
        try:
            call.key_id = verify_request(
                method=call.request.method,
                url=call.request.url,
                headers=call.request.headers,
                body=call.signed_body,
                keys=keys,
                now=clock.utc_now().timestamp(),
                replay_cache=replay_cache,
            )
        except SignatureError as exc:
            raise SignatureError(str(exc), code=401, reason=exc.reason) from exc
        return await nxt(call)

    return middleware


def negotiate_capabilities(shop: Shop, *, tenant: str, locale: str) -> Middleware:
    """Intersect the caller's and the shop's capabilities and build the `RequestContext`."""

    async def middleware(call: Call, nxt: Handler) -> PipelineResponse:
        profile = call.profile or {}
        ucp = profile.get("ucp")
        platform_caps = ucp.get("capabilities") if isinstance(ucp, dict) else None
        wanted = platform_caps if isinstance(platform_caps, dict) and platform_caps else {}
        if any(
            not isinstance(entries, list)
            or any(
                not isinstance(entry, dict) or not isinstance(entry.get("version"), str)
                for entry in entries
            )
            for entries in wanted.values()
        ):
            raise UCPError("Invalid platform capabilities", code=400, reason="invalid_profile")
        active = negotiate(shop.advertised_capabilities(), wanted)
        order = "dev.ucp.shopping.order"
        webhook = None
        if order in active and call.key_id:
            entry = next(e for e in wanted[order] if e["version"] == active[order]["version"])
            config = entry.get("config")
            if isinstance(config, dict) and isinstance(config.get("webhook_url"), str):
                webhook = config["webhook_url"]
                clean_url(webhook)
                _WEBHOOK_POLICY.validate_merchant_host(webhook)
                if not webhook_matches_caller(webhook, call.caller):
                    raise UCPError(
                        "Order webhook must be hosted by the calling platform",
                        code=400,
                        reason="invalid_profile",
                    )
        call.ctx = RequestContext(
            caller_profile_url=call.caller,
            caller_key_id=call.key_id,
            protocol_version=(
                shop.supported_versions[0] if shop.supported_versions else DEFAULT_UCP_VERSION
            ),
            negotiated_capabilities=frozendict({k: str(v["version"]) for k, v in active.items()}),
            tenant_id=tenant,
            locale=locale,
            trace_id=call.trace_id,
            webhook_url=webhook,
        )
        return await nxt(call)

    return middleware


async def capability_gate(call: Call, nxt: Handler) -> PipelineResponse:
    """SEC-07: an operation runs only if its capability was negotiated with this caller.

    Applies whenever the caller's profile is known; without a `ProfileFetcher` (development
    only) there is nothing to negotiate against.
    """
    if call.profile is not None:
        capability = OPERATION_CAPABILITIES.get(call.request.operation)
        if capability is not None and capability not in call.ctx.negotiated_capabilities:
            raise UCPError(
                f"Capability {capability} was not negotiated",
                code=403,
                reason="capability_not_negotiated",
            )
    return await nxt(call)


def validate_operation(shop: Shop) -> Middleware:
    """Reject unknown/disabled operations, missing IDs and server-owned or malformed fields."""

    async def middleware(call: Call, nxt: Handler) -> PipelineResponse:
        req = call.request
        if req.operation not in ROUTES:
            raise UCPError("Unknown UCP operation", code=404, reason="unknown_operation")
        if req.operation == "complete_checkout" and not shop.complete_checkout_enabled:
            raise UCPError(
                "Checkout completion is temporarily disabled", code=503, reason="checkout_disabled"
            )
        if req.operation in ID_REQUIRED and (
            not isinstance(req.payload.get("id"), str) or not req.payload.get("id")
        ):
            raise UCPError(
                f"Operation {req.operation!r} requires 'id'", code=400, reason="invalid_request"
            )
        if req.operation in IDEMPOTENT_OPERATIONS and ROUTES[req.operation][2]:
            validate_patch(req.operation, req.payload, extension_fields=shop.extension_fields())
        return await nxt(call)

    return middleware


def require_idempotency_store(*, key_required: bool) -> Middleware:
    """Fail closed when mutations arrive but no `IdempotencyStore` is configured (BUG-04)."""

    async def middleware(call: Call, nxt: Handler) -> PipelineResponse:
        if key_required and call.request.operation in IDEMPOTENT_OPERATIONS:
            raise StoreUnavailableError(
                "No IdempotencyStore is configured for state-changing operations",
                reason="idempotency_unavailable",
            )
        return await nxt(call)

    return middleware


def idempotency(
    store: IdempotencyStore, *, clock: Clock, ttl_seconds: float, key_required: bool
) -> Middleware:
    """Reserve `(tenant, caller, operation, key)`, replay completed responses, and release the
    lease on failure so the client can retry."""
    return _Idempotency(store, clock=clock, ttl_seconds=ttl_seconds, key_required=key_required)


class _Idempotency:
    """The idempotency middleware, one step per method."""

    def __init__(
        self, store: IdempotencyStore, *, clock: Clock, ttl_seconds: float, key_required: bool
    ) -> None:
        self._store = store
        self._clock = clock
        self._ttl = ttl_seconds
        self._key_required = key_required

    async def __call__(self, call: Call, nxt: Handler) -> PipelineResponse:
        """Run `call` at most once per idempotency key."""
        req = call.request
        if not self._applies(req.operation, req.idempotency_key):
            return await nxt(call)
        key = req.idempotency_key or ""
        scope = jcs([call.ctx.tenant_id, call.caller]).decode()
        lease = new_trace_id()
        body_hash = sha256_bytes(jcs({k: v for k, v in req.payload.items() if k != "meta"}))
        existing = await self._reserve(scope, req.operation, key, body_hash, lease)
        if existing is not None:
            return _replay(existing, body_hash, call.trace_id)
        try:
            response = await nxt(call)
        except BaseException:
            await self._store.release(caller=scope, operation=req.operation, key=key, lease=lease)
            raise
        await self._complete(scope, req.operation, key, response, lease)
        return response

    def _applies(self, operation: str, key: str | None) -> bool:
        """Whether the request is deduplicated; a state-changing call without a key is refused
        when keys are required."""
        if operation not in IDEMPOTENT_OPERATIONS:
            return False
        if key:
            return True
        if self._key_required:
            raise UCPError(
                f"Operation {operation!r} requires an Idempotency-Key",
                code=400,
                reason="idempotency_key_required",
            )
        return False

    async def _reserve(
        self, scope: str, operation: str, key: str, body_hash: bytes, lease: str
    ) -> IdempotencyRecord | None:
        """Reserve the key under `lease`, or the record an earlier request holds; storage
        failures fail closed (503)."""
        try:
            return await self._store.reserve(
                caller=scope,
                operation=operation,
                key=key,
                body_hash=body_hash,
                lease=lease,
                expires_at=self._clock.utc_now().timestamp() + self._ttl,
            )
        except StoreUnavailableError:
            raise
        except Exception as exc:
            raise StoreUnavailableError("Idempotency storage failed") from exc

    async def _complete(
        self, scope: str, operation: str, key: str, response: PipelineResponse, lease: str
    ) -> None:
        """Record the response for replays; storage failures fail closed (503)."""
        try:
            await self._store.complete(
                caller=scope, operation=operation, key=key, response=response.body, lease=lease
            )
        except StoreUnavailableError:
            raise
        except Exception as exc:
            raise StoreUnavailableError("Idempotency completion failed") from exc


def _replay(existing: IdempotencyRecord, body_hash: bytes, trace_id: str) -> PipelineResponse:
    """The stored response of a completed earlier request with the same body; a different body
    or a request still in progress is a 409."""
    if existing.body_hash != body_hash:
        raise ConflictError(
            "Idempotency-Key reused with a different request body", reason="idempotency_conflict"
        )
    if existing.state == "done" and existing.response is not None:
        return PipelineResponse(
            status_code=200,
            body=existing.response,
            headers={"X-Trace-Id": trace_id, "X-Idempotency-Replayed": "true"},
            replayed=True,
        )
    raise ConflictError(
        "A request with this Idempotency-Key is still in progress",
        reason="idempotency_in_progress",
    )


def dispatch(shop: Shop) -> Handler:
    """The innermost handler: run the operation on the `Shop`.

    Checkout responses already carry their `ucp` envelope (built before sealing); every other
    operation gets it here.
    """

    async def handler(call: Call) -> PipelineResponse:
        operation = call.request.operation
        body = await shop.handle_operation(
            operation,
            {k: v for k, v in call.request.payload.items() if k != "meta"},
            call.ctx,
        )
        if not operation.endswith("_checkout"):
            root = OPERATION_CAPABILITIES[operation]
            body = {**body, "ucp": shop.response_ucp(root, call.ctx, body.get("ucp"))}
        return PipelineResponse(status_code=200, body=body, headers={"X-Trace-Id": call.trace_id})

    return handler


__all__ = [
    "OPERATION_CAPABILITIES",
    "Call",
    "Handler",
    "Middleware",
    "PipelineRequest",
    "PipelineResponse",
    "audit",
    "authenticate",
    "capability_gate",
    "compose",
    "dispatch",
    "extract_agent_profile_url",
    "fetch_profile",
    "idempotency",
    "identify_caller",
    "limit_body",
    "negotiate_capabilities",
    "normalize_errors",
    "precheck_signature",
    "rate_limit",
    "require_idempotency_store",
    "validate_operation",
]
