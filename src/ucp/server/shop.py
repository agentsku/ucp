"""MerchantServer: the merchant side of UCP, composed of focused parts.

`ProfilePublisher` says what the merchant offers, `CheckoutFlow` runs checkouts and payment,
`routes` serves the other operations, all over one shared `ShopPorts`. The server wires them and
builds the request pipeline and ASGI app around them.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from ucp.core.clock import Clock, SystemClock
from ucp.core.context import RequestContext
from ucp.jose import Signer
from ucp.protocol.versions import DEFAULT_UCP_VERSION
from ucp.server import routes
from ucp.server.checkout_flow import CheckoutFlow, CheckoutRecords, CheckoutSettings
from ucp.server.extensions import CheckoutExtension
from ucp.server.ports import (
    AskPort,
    AuditStore,
    CartPort,
    CatalogPort,
    CheckoutPort,
    IdempotencyStore,
    LocationPort,
    OrderPort,
    OutboxStore,
    PaymentPort,
    ProfileFetcher,
    RateLimiter,
)
from ucp.server.profile import ProfilePublisher
from ucp.server.shop_ports import ShopPorts
from ucp.transports.embedded import delegation_method

if TYPE_CHECKING:
    from ucp.server.pipeline import PipelineConfig, RequestPipeline
    from ucp.transports._asgi import ASGIApp


class MerchantServer:
    """The merchant server: profile, checkout and the other operations over shared ports.

    Its adapters are in `ports` (one `ShopPorts`, shared by every part, so swapping one there
    changes them all).

    `embedded_delegate=None` disables the Embedded Checkout Protocol; a sequence (possibly empty)
    offers it, with the delegations each session allows in `config.delegate` (PROTO-15).
    """

    def __init__(
        self,
        *,
        profile: Mapping[str, Any] | None = None,
        catalog: CatalogPort | None = None,
        cart: CartPort | None = None,
        checkout: CheckoutPort | None = None,
        order: OrderPort | None = None,
        location: LocationPort | None = None,
        ask: AskPort | None = None,
        payment: PaymentPort | None = None,
        signer: Signer | None = None,
        keys: Signer | None = None,
        outbox: OutboxStore | None = None,
        clock: Clock | None = None,
        supported_versions: Sequence[str] = (DEFAULT_UCP_VERSION,),
        extensions: Sequence[CheckoutExtension] = (),
        complete_checkout_enabled: bool = True,
        handoff_base_url: str | None = None,
        version_profiles: Mapping[str, str] | None = None,
        embedded_delegate: Sequence[str] | None = None,
    ) -> None:
        """Wire the parts over the given ports; extensions are validated against the keys."""
        resolved_keys = signer if signer is not None else keys
        self.ports = ShopPorts(
            catalog=catalog,
            cart=cart,
            checkout=checkout,
            order=order,
            location=location,
            ask=ask,
            payment=payment,
            keys=resolved_keys,
            outbox=outbox,
        )
        self._clock = clock or SystemClock()
        _check_extensions(extensions, resolved_keys)
        self.extensions: tuple[CheckoutExtension, ...] = tuple(extensions)
        delegate = None if embedded_delegate is None else tuple(embedded_delegate)
        for name in delegate or ():
            delegation_method(name)
        self.settings = CheckoutSettings(complete_checkout_enabled, handoff_base_url)
        self.profile = ProfilePublisher(
            self.ports,
            base_profile=profile or {},
            supported_versions=supported_versions,
            extensions=self.extensions,
            version_profiles=version_profiles or {},
            embedded_delegate=delegate,
        )
        self._records = CheckoutRecords(
            self.ports,
            extensions=self.extensions,
            envelope=self.profile.envelope,
            clock=self._clock,
            settings=lambda: self.settings,
        )
        self._checkouts = CheckoutFlow(
            self.ports,
            self._records,
            extensions=self.extensions,
            clock=self._clock,
            settings=lambda: self.settings,
        )

    @property
    def supported_versions(self) -> tuple[str, ...]:
        """The UCP versions this server speaks, newest first."""
        return self.profile.supported_versions

    @property
    def complete_checkout_enabled(self) -> bool:
        """Whether `complete_checkout` is served (the hand-off model turns it off)."""
        return self.settings.complete_enabled

    @complete_checkout_enabled.setter
    def complete_checkout_enabled(self, value: bool) -> None:
        self.settings = CheckoutSettings(value, self.settings.handoff_base_url)

    def create_pipeline(
        self,
        *,
        config: PipelineConfig | None = None,
        idempotency: IdempotencyStore | None = None,
        audit: AuditStore | None = None,
        profile_fetcher: ProfileFetcher | None = None,
        rate_limiter: RateLimiter | None = None,
    ) -> RequestPipeline:
        """Build a `RequestPipeline` bound to this server."""
        from ucp.server.pipeline import RequestPipeline

        return RequestPipeline(
            self,
            config=config,
            idempotency=idempotency,
            audit=audit,
            profile_fetcher=profile_fetcher,
            rate_limiter=rate_limiter,
            clock=self._clock,
        )

    def asgi_app(
        self,
        *,
        public_base_url: str = "https://shop.example",
        rest_prefix: str | None = "/ucp",
        mcp_path: str | None = "/mcp",
        pipeline: RequestPipeline | None = None,
        config: PipelineConfig | None = None,
        idempotency: IdempotencyStore | None = None,
        audit: AuditStore | None = None,
        profile_fetcher: ProfileFetcher | None = None,
        rate_limiter: RateLimiter | None = None,
        trusted_proxies: Iterable[str] = (),
    ) -> ASGIApp:
        """Build a zero-dependency ASGI app serving discovery, REST, and/or stateless MCP."""
        from ucp.transports._asgi import create_ucp_asgi_app

        resolved_pipe = pipeline or self.create_pipeline(
            config=config,
            idempotency=idempotency,
            audit=audit,
            profile_fetcher=profile_fetcher,
            rate_limiter=rate_limiter,
        )
        return create_ucp_asgi_app(
            resolved_pipe,
            public_base_url=public_base_url,
            rest_prefix=rest_prefix,
            mcp_path=mcp_path,
            trusted_proxies=trusted_proxies,
        )

    def advertised_capabilities(self) -> dict[str, list[dict[str, Any]]]:
        """Only advertise capabilities backed by a configured port."""
        return self.profile.capabilities()

    async def profile_document(
        self, *, mcp_endpoint: str | None = None, rest_endpoint: str | None = None
    ) -> dict[str, Any]:
        """The live `/.well-known/ucp` JSON document including public JWKs."""
        return await self.profile.document(mcp_endpoint=mcp_endpoint, rest_endpoint=rest_endpoint)

    def response_ucp(self, root: str, ctx: RequestContext, existing: Any = None) -> dict[str, Any]:
        """The PROTO-01 `ucp` envelope of a response rooted at capability `root`."""
        return self.profile.envelope(root, ctx, existing)

    def extension_fields(self) -> frozenset[str]:
        """Checkout wire fields owned by registered extensions."""
        return self._records.extension_fields

    async def handle_operation(
        self, operation: str, payload: dict[str, Any], ctx: RequestContext
    ) -> dict[str, Any]:
        """Serve a logical UCP operation: checkout ones through `CheckoutFlow`, the rest through
        their port's route."""
        if operation.endswith("_checkout"):
            return await self._checkouts.handle(operation, payload, ctx)
        return await routes.dispatch(self.ports, operation, payload, ctx)

    async def reconcile_checkout(
        self, checkout_id: str, ctx: RequestContext | None = None
    ) -> dict[str, Any]:
        """Settle a checkout whose payment outcome is unknown; trusted workers may omit `ctx`."""
        return await self._checkouts.reconcile(checkout_id, ctx)


def _check_extensions(extensions: Sequence[CheckoutExtension], keys: Signer | None) -> None:
    """Extensions must have unique names and wire fields, and accept the server's keys."""
    names = [ext.name for ext in extensions]
    fields = [ext.field for ext in extensions]
    if len(set(names)) != len(names) or len(set(fields)) != len(fields):
        raise ValueError("Checkout extensions must have unique names and wire fields")
    for ext in extensions:
        ext.validate(keys)


Shop = MerchantServer
