"""The server request pipeline: the default middleware chain shared by REST and MCP."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from ucp.core.clock import Clock, SystemClock
from ucp.core.context import RequestContext
from ucp.core.ids import new_trace_id
from ucp.protocol.signatures import ReplayCache
from ucp.protocol.versions import DEFAULT_UCP_VERSION
from ucp.server import middleware as mw
from ucp.server.middleware import (
    Call,
    Middleware,
    PipelineRequest,
    PipelineResponse,
    extract_agent_profile_url,
)
from ucp.server.ports import AuditStore, IdempotencyStore, ProfileFetcher, RateLimiter
from ucp.server.shop import Shop
from ucp.server.stores import MokaReplayCache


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
        """Strict production configuration forbidding in-memory test stores."""
        return cls(
            require_agent_identity=True,
            require_signature=True,
            require_idempotency_key=True,
            allow_in_memory_stores=False,
        )


def _in_memory(store: object) -> bool:
    return bool(getattr(store, "is_in_memory", False))


class RequestPipeline:
    """Runs every request through the default middleware chain, outermost first:

    audit? → errors → body limit → identify → rate limit? → signature precheck (SEC-11) →
    profile fetch? → authenticate → negotiate → capability gate (SEC-07) → validate →
    `extra` middleware → idempotency → `Shop`.

    Parts marked `?` are attached only when configured. Without an `IdempotencyStore`,
    state-changing operations fail closed (503) unless `require_idempotency_key` is off.
    """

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
        middleware: Sequence[Middleware] = (),
        clock: Clock | None = None,
    ) -> None:
        self.shop = shop
        self.config = config = config or PipelineConfig()
        self.clock = clock = clock or SystemClock()
        if not config.allow_in_memory_stores:
            if idempotency is None or _in_memory(idempotency):
                raise ValueError("Production pipeline requires a persistent IdempotencyStore")
            if audit is None or _in_memory(audit):
                raise ValueError("Production pipeline requires a persistent AuditStore")
            if config.require_signature and profile_fetcher is None:
                raise ValueError("Production pipeline requires a ProfileFetcher")
        self.idempotency = idempotency
        self.audit = audit
        self.profile_fetcher = profile_fetcher
        self.rate_limiter = rate_limiter
        self.replay_cache = replay_cache if replay_cache is not None else MokaReplayCache()

        chain: list[Middleware] = []
        if audit is not None:
            chain.append(mw.audit(audit, clock))
        chain += [
            mw.normalize_errors,
            mw.limit_body(config.max_body_bytes),
            mw.identify_caller(required=config.require_agent_identity),
        ]
        if rate_limiter is not None:
            chain.append(mw.rate_limit(rate_limiter))
        chain.append(
            mw.precheck_signature(
                required=config.require_signature, clock=clock, require_nonce=True
            )
        )
        if profile_fetcher is not None:
            chain.append(mw.fetch_profile(profile_fetcher))
        chain += [
            mw.authenticate(
                required=config.require_signature, clock=clock, replay_cache=self.replay_cache
            ),
            mw.negotiate_capabilities(
                shop, tenant=config.default_tenant, locale=config.default_locale
            ),
            mw.capability_gate,
            mw.validate_operation(shop),
            *middleware,
        ]
        if idempotency is not None:
            chain.append(
                mw.idempotency(
                    idempotency,
                    clock=clock,
                    ttl_seconds=config.idempotency_ttl_seconds,
                    key_required=config.require_idempotency_key,
                )
            )
        else:
            chain.append(mw.require_idempotency_store(key_required=config.require_idempotency_key))
        self.middleware: tuple[Middleware, ...] = tuple(chain)
        self._handler = mw.compose(chain, mw.dispatch(shop))

    async def handle(self, req: PipelineRequest) -> PipelineResponse:
        """Run `req` through the middleware chain."""
        trace_id = req.trace_id or new_trace_id()
        call = Call(
            request=req,
            trace_id=trace_id,
            ctx=RequestContext(
                caller_profile_url="anonymous",
                protocol_version=DEFAULT_UCP_VERSION,
                tenant_id=self.config.default_tenant,
                locale=self.config.default_locale,
                trace_id=trace_id,
            ),
        )
        return await self._handler(call)


__all__ = [
    "PipelineConfig",
    "PipelineRequest",
    "PipelineResponse",
    "RequestPipeline",
    "extract_agent_profile_url",
]
