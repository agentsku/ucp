"""`MerchantApp`: the single merchant entry point, directly servable as an ASGI 3.0 app.

Register capabilities with decorators (`@app.search_catalog`, ...) or pass hexagonal ports
(`catalog=`, `cart=`, `checkout=`, ...); both compile to the same `Shop` + `RequestPipeline`.
`/.well-known/ucp` is generated from what is registered, so only backed capabilities are
advertised::

    app = MerchantApp(base_url="https://shop.example", signer=signer, idempotency=store,
                      profile_fetcher=fetcher, checkout=checkout_port)

    @app.search_catalog
    async def search(query: dict, ctx: RequestContext) -> dict: ...

    # uvicorn main:app
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from ucp.protocol.signatures import ReplayCache
from ucp.protocol.versions import DEFAULT_UCP_VERSION
from ucp.server.extensions import CheckoutExtension
from ucp.server.middleware import Middleware
from ucp.server.pipeline import PipelineConfig, RequestPipeline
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
from ucp.server.shop import Shop

if TYPE_CHECKING:
    from ucp.core.clock import Clock
    from ucp.core.context import RequestContext
    from ucp.jose import Signer
    from ucp.transports._asgi import ASGIApp, Receive, Scope, Send

type Doc = dict[str, Any]
type AsyncHandler = Callable[..., Awaitable[Any]]

_CAPABILITY_HANDLERS: Mapping[str, tuple[str, ...]] = frozendict(
    {
        "catalog": ("search_catalog", "lookup_catalog", "get_product"),
        "cart": ("create_cart", "get_cart", "update_cart", "cancel_cart"),
        "order": ("get_order", "put_order", "order_permalink"),
        "location": ("search_locations", "lookup_locations"),
        "ask": ("ask_business",),
    }
)


class _CatalogHandlers:
    def __init__(self, fns: Mapping[str, AsyncHandler]) -> None:
        self._fns = fns

    async def search(self, query: Doc, ctx: RequestContext) -> Doc:
        return await self._fns["search_catalog"](query, ctx)

    async def lookup(self, ids: list[str], ctx: RequestContext) -> Doc:
        return await self._fns["lookup_catalog"](ids, ctx)

    async def get_product(self, product_id: str, ctx: RequestContext) -> Doc:
        return await self._fns["get_product"](product_id, ctx)


class _CartHandlers:
    def __init__(self, fns: Mapping[str, AsyncHandler]) -> None:
        self._fns = fns

    async def create(self, data: Doc, ctx: RequestContext) -> Doc:
        return await self._fns["create_cart"](data, ctx)

    async def get(self, cart_id: str, ctx: RequestContext) -> Doc:
        return await self._fns["get_cart"](cart_id, ctx)

    async def update(self, cart_id: str, data: Doc, ctx: RequestContext) -> Doc:
        return await self._fns["update_cart"](cart_id, data, ctx)

    async def cancel(self, cart_id: str, ctx: RequestContext) -> Doc:
        return await self._fns["cancel_cart"](cart_id, ctx)


class _OrderHandlers:
    def __init__(self, fns: Mapping[str, Callable[..., Any]]) -> None:
        self._fns = fns

    def permalink(self, order_id: str, ctx: RequestContext) -> str:
        return self._fns["order_permalink"](order_id, ctx)

    async def put(self, order: Doc, ctx: RequestContext) -> None:
        await self._fns["put_order"](order, ctx)

    async def get(self, order_id: str, ctx: RequestContext) -> Doc:
        return await self._fns["get_order"](order_id, ctx)


class _LocationHandlers:
    def __init__(self, fns: Mapping[str, AsyncHandler]) -> None:
        self._fns = fns

    async def search(self, request: Doc, ctx: RequestContext) -> Doc:
        return await self._fns["search_locations"](request, ctx)

    async def lookup(self, request: Doc, ctx: RequestContext) -> Doc:
        return await self._fns["lookup_locations"](request, ctx)


class _AskHandlers:
    def __init__(self, fns: Mapping[str, AsyncHandler]) -> None:
        self._fns = fns

    async def ask(self, request: Doc, ctx: RequestContext) -> Doc:
        return await self._fns["ask_business"](request, ctx)


_ADAPTERS: Mapping[str, Callable[[Mapping[str, Callable[..., Any]]], Any]] = frozendict(
    {
        "catalog": _CatalogHandlers,
        "cart": _CartHandlers,
        "order": _OrderHandlers,
        "location": _LocationHandlers,
        "ask": _AskHandlers,
    }
)


class MerchantApp:
    """Merchant server: discovery, REST and stateless MCP behind one ASGI callable.

    Security defaults fail closed: requests must be RFC 9421-signed by the caller's profile
    keys (`profile_fetcher`), operations must belong to a negotiated capability, and
    state-changing operations need an `idempotency` store. Handlers must be registered before
    the first request is served.
    """

    def __init__(
        self,
        *,
        base_url: str,
        signer: Signer | None = None,
        idempotency: IdempotencyStore | None = None,
        audit: AuditStore | None = None,
        profile_fetcher: ProfileFetcher | None = None,
        rate_limiter: RateLimiter | None = None,
        replay_cache: ReplayCache | None = None,
        config: PipelineConfig | None = None,
        middleware: Sequence[Middleware] = (),
        extensions: Sequence[CheckoutExtension] = (),
        catalog: CatalogPort | None = None,
        cart: CartPort | None = None,
        checkout: CheckoutPort | None = None,
        order: OrderPort | None = None,
        location: LocationPort | None = None,
        ask: AskPort | None = None,
        payment: PaymentPort | None = None,
        outbox: OutboxStore | None = None,
        profile: Mapping[str, Any] | None = None,
        supported_versions: Sequence[str] = (DEFAULT_UCP_VERSION,),
        version_profiles: Mapping[str, str] | None = None,
        embedded_delegate: Sequence[str] | None = None,
        handoff_base_url: str | None = None,
        rest_prefix: str | None = "/ucp",
        mcp_path: str | None = "/mcp",
        trusted_proxies: Iterable[str] = (),
        clock: Clock | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._ports: dict[str, Any] = {
            "catalog": catalog,
            "cart": cart,
            "order": order,
            "location": location,
            "ask": ask,
        }
        self._handlers: dict[str, Callable[..., Any]] = {}
        self._shop_kwargs: dict[str, Any] = {
            "checkout": checkout,
            "payment": payment,
            "signer": signer,
            "outbox": outbox,
            "profile": profile,
            "supported_versions": supported_versions,
            "version_profiles": version_profiles,
            "embedded_delegate": embedded_delegate,
            "extensions": extensions,
            "handoff_base_url": handoff_base_url,
            "clock": clock,
        }
        self._pipeline_kwargs: dict[str, Any] = {
            "config": config,
            "idempotency": idempotency,
            "audit": audit,
            "profile_fetcher": profile_fetcher,
            "rate_limiter": rate_limiter,
            "replay_cache": replay_cache,
            "middleware": middleware,
            "clock": clock,
        }
        self._asgi_kwargs: dict[str, Any] = {
            "rest_prefix": rest_prefix,
            "mcp_path": mcp_path,
            "trusted_proxies": tuple(trusted_proxies),
        }
        self._pipeline: RequestPipeline | None = None
        self._asgi: ASGIApp | None = None

    # -- Decorator registration -------------------------------------------------------------

    def _register[F: Callable[..., Any]](self, name: str, fn: F) -> F:
        if self._pipeline is not None:
            raise RuntimeError("Register handlers before the app serves its first request")
        if name in self._handlers:
            raise ValueError(f"A {name} handler is already registered")
        self._handlers[name] = fn
        return fn

    def search_catalog[F: AsyncHandler](self, fn: F) -> F:
        """`async (query: dict, ctx) -> dict`."""
        return self._register("search_catalog", fn)

    def lookup_catalog[F: AsyncHandler](self, fn: F) -> F:
        """`async (ids: list[str], ctx) -> dict`."""
        return self._register("lookup_catalog", fn)

    def get_product[F: AsyncHandler](self, fn: F) -> F:
        """`async (product_id: str, ctx) -> dict`."""
        return self._register("get_product", fn)

    def create_cart[F: AsyncHandler](self, fn: F) -> F:
        """`async (data: dict, ctx) -> dict`; scope the cart to `ctx.principal`."""
        return self._register("create_cart", fn)

    def get_cart[F: AsyncHandler](self, fn: F) -> F:
        """`async (cart_id: str, ctx) -> dict`; only the owner's carts."""
        return self._register("get_cart", fn)

    def update_cart[F: AsyncHandler](self, fn: F) -> F:
        """`async (cart_id: str, data: dict, ctx) -> dict`."""
        return self._register("update_cart", fn)

    def cancel_cart[F: AsyncHandler](self, fn: F) -> F:
        """`async (cart_id: str, ctx) -> dict`."""
        return self._register("cancel_cart", fn)

    def get_order[F: AsyncHandler](self, fn: F) -> F:
        """`async (order_id: str, ctx) -> dict`; only the owner's orders."""
        return self._register("get_order", fn)

    def put_order[F: AsyncHandler](self, fn: F) -> F:
        """`async (order: dict, ctx) -> None`; idempotently store a completed order."""
        return self._register("put_order", fn)

    def order_permalink[F: Callable[..., str]](self, fn: F) -> F:
        """`(order_id: str, ctx) -> str`; the merchant URL of an order."""
        return self._register("order_permalink", fn)

    def search_locations[F: AsyncHandler](self, fn: F) -> F:
        """`async (request: dict, ctx) -> dict`; read-only (`ctx.read_only` is set)."""
        return self._register("search_locations", fn)

    def lookup_locations[F: AsyncHandler](self, fn: F) -> F:
        """`async (request: dict, ctx) -> dict`; read-only (`ctx.read_only` is set)."""
        return self._register("lookup_locations", fn)

    def ask_business[F: AsyncHandler](self, fn: F) -> F:
        """`async (request: dict, ctx) -> dict`. Ask answers; it MUST NOT change any state."""
        return self._register("ask_business", fn)

    # -- Build & serve ----------------------------------------------------------------------

    def _resolve_ports(self) -> dict[str, Any]:
        ports = dict(self._ports)
        for capability, names in _CAPABILITY_HANDLERS.items():
            registered = [n for n in names if n in self._handlers]
            if not registered:
                continue
            if ports[capability] is not None:
                raise ValueError(
                    f"{capability} has both a port and decorator handlers; use one or the other"
                )
            if missing := [n for n in names if n not in self._handlers]:
                raise ValueError(f"{capability} handlers are incomplete; missing {missing}")
            ports[capability] = _ADAPTERS[capability]({n: self._handlers[n] for n in names})
        return ports

    @property
    def pipeline(self) -> RequestPipeline:
        """The compiled pipeline (built on first access; handlers are frozen afterwards)."""
        if self._pipeline is None:
            shop = Shop(**self._resolve_ports(), **self._shop_kwargs)
            self._pipeline = RequestPipeline(shop, **self._pipeline_kwargs)
        return self._pipeline

    @property
    def shop(self) -> Shop:
        """The compiled `Shop` (e.g. for `reconcile_checkout` workers)."""
        return self.pipeline.shop

    @property
    def asgi(self) -> ASGIApp:
        """The compiled ASGI application."""
        if self._asgi is None:
            from ucp.transports._asgi import create_ucp_asgi_app

            self._asgi = create_ucp_asgi_app(
                self.pipeline, public_base_url=self.base_url, **self._asgi_kwargs
            )
        return self._asgi

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self.asgi(scope, receive, send)


__all__ = ["MerchantApp"]
