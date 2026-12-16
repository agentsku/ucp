"""12-step server request pipeline shared by REST and MCP transports."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

import http_sf
from pydantic import ValidationError

from ucp.core.clock import Clock, SystemClock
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
from ucp.protocol.operations import ID_REQUIRED as _ID_REQUIRED_OPERATIONS
from ucp.protocol.operations import IDEMPOTENT_OPERATIONS, ROUTES, validate_patch
from ucp.protocol.policy import SafeHTTPSHostPolicy, clean_url
from ucp.protocol.signatures import MUTATING_METHODS, ReplayCache, verify_request
from ucp.protocol.versions import DEFAULT_UCP_VERSION
from ucp.server.ports import (
    AuditEntry,
    AuditStore,
    IdempotencyStore,
    ProfileFetcher,
    RateLimiter,
)
from ucp.server.shop import Shop
from ucp.server.stores import (
    InMemoryAuditStore,
    InMemoryIdempotencyStore,
    MokaReplayCache,
    SlidingWindowRateLimiter,
)

_WEBHOOK_POLICY = SafeHTTPSHostPolicy()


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


@dataclass(frozen=True, slots=True)
class PipelineConfig:
    """Security and operational settings for the server request pipeline."""

    max_body_bytes: int = 1_048_576
    require_agent_identity: bool = True
    require_signature: bool = True
    require_idempotency_key: bool = True
    allow_in_memory_stores: bool = True
    idempotency_ttl_seconds: float = 48 * 3600.0
    default_tenant: str = "default"
    default_locale: str = "en-US"

    @classmethod
    def insecure_dev(cls) -> PipelineConfig:
        """Relaxed single-process development configuration (never use in production)."""
        return cls(
            require_signature=False,
            require_idempotency_key=False,
            allow_in_memory_stores=True,
        )

    @classmethod
    def production(cls) -> PipelineConfig:
        """Strict production configuration forbidding in-memory idempotency/audit stores."""
        return cls(
            require_agent_identity=True,
            require_signature=True,
            require_idempotency_key=True,
            allow_in_memory_stores=False,
        )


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


class RequestPipeline:
    """Executes the 12-step UCP server pipeline: limit, identify, profile, auth, negotiate,
    authorize, idempotency, validate, execute, guard, record, respond."""

    def __init__(
        self,
        shop: Shop,
        *,
        config: PipelineConfig | None = None,
        idempotency: IdempotencyStore | None = None,
        audit: AuditStore | None = None,
        profile_fetcher: ProfileFetcher | None = None,
        rate_limiter: RateLimiter | None = None,
        replay_cache: ReplayCache | None = None,
        clock: Clock | None = None,
    ) -> None:
        self.shop = shop
        self.config = config or PipelineConfig()
        self.clock = clock or SystemClock()
        if not self.config.allow_in_memory_stores:
            if idempotency is None or getattr(idempotency, "is_in_memory", False):
                raise ValueError("Production pipeline requires a persistent IdempotencyStore")
            if audit is None or getattr(audit, "is_in_memory", False):
                raise ValueError("Production pipeline requires a persistent AuditStore")
            if self.config.require_signature and profile_fetcher is None:
                raise ValueError("Production pipeline requires a ProfileFetcher")
        self.idempotency = idempotency or InMemoryIdempotencyStore(clock=self.clock)
        self.audit = audit or InMemoryAuditStore()
        self.profile_fetcher = profile_fetcher
        self.rate_limiter = rate_limiter or SlidingWindowRateLimiter(clock=self.clock)
        self.replay_cache = replay_cache or MokaReplayCache()

    async def _identify_and_limit(self, req: PipelineRequest) -> tuple[str, dict[str, Any]]:
        """Steps 1-3: enforce body/rate limits, identify caller, and safely fetch profile."""
        if len(req.raw_body) > self.config.max_body_bytes:
            raise PayloadTooLargeError(
                f"Request body {len(req.raw_body)} exceeds {self.config.max_body_bytes} bytes"
            )
        profile_url = extract_agent_profile_url(req.headers, req.payload)
        if profile_url is None and self.config.require_agent_identity:
            raise UCPError(
                "Missing caller UCP-Agent profile URL",
                code=401,
                reason="agent_identity_missing",
            )
        caller = profile_url or "anonymous"
        if self.rate_limiter is not None and not await self.rate_limiter.allow(caller):
            raise RateLimitError(f"Rate limit exceeded for {caller}")

        caller_profile: dict[str, Any] = {}
        if profile_url is not None and self.profile_fetcher is not None:
            if self.config.require_signature and not any(
                k.lower() == "signature" for k in req.headers
            ):
                raise SignatureError("Missing signature", code=401, reason="signature_missing")
            caller_profile = await self.profile_fetcher.fetch(profile_url)
        return caller, caller_profile

    def _authenticate(self, req: PipelineRequest, caller_profile: dict[str, Any]) -> str | None:
        """Step 4: verify RFC 9421 request signature against caller profile keys."""
        has_sig = any(k.lower() == "signature" for k in req.headers)
        if not self.config.require_signature and not has_sig:
            return None
        caller_keys = caller_profile.get("keys") or []
        if not isinstance(caller_keys, list) or not caller_keys:
            raise SignatureError(
                "Caller profile has no signing keys", code=401, reason="key_not_found"
            )
        has_digest = any(k.lower() == "content-digest" for k in req.headers)
        # b"" is a real body on mutations: its digest must still be signed (SEC-03).
        has_body = req.method.upper() in MUTATING_METHODS or req.raw_body or has_digest
        body = req.raw_body if has_body else None
        try:
            return verify_request(
                method=req.method,
                url=req.url,
                headers=req.headers,
                body=body,
                keys=caller_keys,
                now=self.clock.utc_now().timestamp(),
                replay_cache=self.replay_cache,
            )
        except SignatureError as exc:
            raise SignatureError(str(exc), code=401, reason=exc.reason) from exc

    def _build_context(
        self,
        caller: str,
        caller_kid: str | None,
        caller_profile: dict[str, Any],
        trace_id: str,
    ) -> RequestContext:
        """Step 5: negotiate capabilities and build explicit RequestContext."""
        shop_caps = self.shop.advertised_capabilities()
        ucp = caller_profile.get("ucp")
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
            raise UCPError("Invalid platform capabilities", code=400)
        active = negotiate(shop_caps, wanted)
        order = "dev.ucp.shopping.order"
        webhook = None
        if order in active and caller_kid:
            entry = next(e for e in wanted[order] if e["version"] == active[order]["version"])
            config = entry.get("config")
            if isinstance(config, dict) and isinstance(config.get("webhook_url"), str):
                webhook = config["webhook_url"]
                clean_url(webhook)
                _WEBHOOK_POLICY.validate_merchant_host(webhook)
        negotiated_caps = frozendict({k: str(v["version"]) for k, v in active.items()})
        proto_ver = (
            self.shop.supported_versions[0] if self.shop.supported_versions else DEFAULT_UCP_VERSION
        )
        return RequestContext(
            caller_profile_url=caller,
            caller_key_id=caller_kid,
            protocol_version=proto_ver,
            negotiated_capabilities=negotiated_caps,
            tenant_id=self.config.default_tenant,
            locale=self.config.default_locale,
            trace_id=trace_id,
            webhook_url=webhook,
        )

    async def _reserve_idempotency(
        self, req: PipelineRequest, caller: str, trace_id: str, lease: str
    ) -> PipelineResponse | None:
        """Step 7: atomically reserve `(caller, operation, key)` or return replay."""
        if req.operation not in IDEMPOTENT_OPERATIONS:
            return None
        if not req.idempotency_key:
            if self.config.require_idempotency_key:
                raise UCPError(
                    f"Operation {req.operation!r} requires an Idempotency-Key",
                    code=400,
                    reason="idempotency_key_required",
                )
            return None

        body_hash = sha256_bytes(jcs({k: v for k, v in req.payload.items() if k != "meta"}))
        try:
            existing = await self.idempotency.reserve(
                caller=caller,
                operation=req.operation,
                key=req.idempotency_key,
                body_hash=body_hash,
                lease=lease,
                expires_at=self.clock.utc_now().timestamp() + self.config.idempotency_ttl_seconds,
            )
        except StoreUnavailableError:
            raise
        except Exception as exc:
            raise StoreUnavailableError("Idempotency storage failed") from exc

        if existing is None:
            return None
        if existing.body_hash != body_hash:
            raise ConflictError(
                f"Idempotency-Key {req.idempotency_key!r} reused with different request body",
                reason="idempotency_conflict",
            )
        if existing.state == "done" and existing.response is not None:
            return PipelineResponse(
                status_code=200,
                body=existing.response,
                headers={"X-Trace-Id": trace_id, "X-Idempotency-Replayed": "true"},
                replayed=True,
            )
        raise ConflictError(
            f"Request with Idempotency-Key {req.idempotency_key!r} is still in progress",
            reason="idempotency_in_progress",
        )

    async def _complete_idempotency(
        self, req: PipelineRequest, caller: str, result_body: dict[str, Any], lease: str
    ) -> None:
        if req.operation not in IDEMPOTENT_OPERATIONS or not req.idempotency_key:
            return
        try:
            await self.idempotency.complete(
                caller=caller,
                operation=req.operation,
                key=req.idempotency_key,
                response=result_body,
                lease=lease,
            )
        except StoreUnavailableError:
            raise
        except Exception as exc:
            raise StoreUnavailableError("Idempotency completion failed") from exc

    async def _record_audit(
        self,
        req: PipelineRequest,
        ctx: RequestContext,
        caller: str,
        trace_id: str,
        outcome: str,
        error_code: str | None,
        result: dict[str, Any],
    ) -> None:
        total = extract_checkout_total(result) if req.operation.endswith("_checkout") else None
        await self.audit.record(
            AuditEntry(
                trace_id=trace_id,
                caller=caller,
                tenant_id=ctx.tenant_id,
                operation=req.operation,
                protocol_version=ctx.protocol_version,
                outcome=outcome,
                total_minor=total.amount_minor if total else None,
                currency=total.currency if total else None,
                error_code=error_code,
                recorded_at=self.clock.utc_now().timestamp(),
            )
        )

    def _validate_operation(self, req: PipelineRequest) -> None:
        if req.operation == "complete_checkout" and not self.shop.complete_checkout_enabled:
            raise UCPError(
                "Checkout completion is temporarily disabled",
                code=503,
                reason="checkout_disabled",
            )
        if req.operation in _ID_REQUIRED_OPERATIONS and (
            not isinstance(req.payload.get("id"), str) or not req.payload.get("id")
        ):
            raise UCPError(
                f"Operation {req.operation!r} requires 'id'",
                code=400,
                reason="invalid_request",
            )
        if req.operation in IDEMPOTENT_OPERATIONS and ROUTES[req.operation][2]:
            validate_patch(
                req.operation, req.payload, extension_fields=self.shop.extension_fields()
            )

    async def _execute_with_idempotency(
        self, req: PipelineRequest, ctx: RequestContext, scope: str, trace_id: str
    ) -> PipelineResponse:
        lease = new_trace_id()
        if (replayed := await self._reserve_idempotency(req, scope, trace_id, lease)) is not None:
            return replayed
        try:
            result_body = await self.shop.handle_operation(
                req.operation, {k: v for k, v in req.payload.items() if k != "meta"}, ctx
            )
        except BaseException:
            if req.operation in IDEMPOTENT_OPERATIONS and req.idempotency_key:
                await self.idempotency.release(
                    caller=scope, operation=req.operation, key=req.idempotency_key, lease=lease
                )
            raise
        await self._complete_idempotency(req, scope, result_body, lease)
        return PipelineResponse(
            status_code=200,
            body=result_body,
            headers={"X-Trace-Id": trace_id},
            replayed=False,
        )

    async def handle(self, req: PipelineRequest) -> PipelineResponse:
        """Execute the 12-step server request pipeline and record an audit entry."""
        trace_id = req.trace_id or new_trace_id()
        caller = "anonymous"
        ctx = RequestContext(
            caller_profile_url=caller,
            protocol_version=DEFAULT_UCP_VERSION,
            tenant_id=self.config.default_tenant,
            locale=self.config.default_locale,
            trace_id=trace_id,
        )
        result_body: dict[str, Any] = {}
        outcome = "ok"
        error_code: str | None = None

        try:
            caller, caller_profile = await self._identify_and_limit(req)
            caller_kid = self._authenticate(req, caller_profile)
            ctx = self._build_context(caller, caller_kid, caller_profile, trace_id)
            self._validate_operation(req)
            scope = jcs([ctx.tenant_id, caller]).decode()
            response = await self._execute_with_idempotency(req, ctx, scope, trace_id)
            outcome = "replay" if response.replayed else "ok"
            result_body = response.body
            return response
        except UCPError as exc:
            outcome, error_code = "error", exc.reason or "ucp_error"
            raise
        except IllegalTransitionError as exc:
            outcome, error_code = "error", "invalid_transition"
            raise ConflictError("Invalid checkout transition", reason=error_code) from exc
        except (ValidationError, JOSEError) as exc:
            outcome, error_code = "error", "invalid_request"
            raise UCPError("Invalid request", code=400, reason=error_code) from exc
        except Exception as exc:
            logging.getLogger(__name__).exception("Operation failed")
            outcome, error_code = "error", "internal_error"
            raise UCPError("Internal server error", code=500, reason=error_code) from exc
        finally:
            try:
                await self._record_audit(
                    req, ctx, caller, trace_id, outcome, error_code, result_body
                )
            except Exception:
                logging.getLogger(__name__).exception("Failed to write audit entry")
