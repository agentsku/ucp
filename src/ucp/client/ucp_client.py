"""High-level transport-agnostic UCP client (`UCPClient`) and typed `MerchantSession`."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

import httpx2

from ucp.client.extensions import ClientExtension
from ucp.client.profile_fetcher import (
    SafeProfileFetcher,
    make_guarded_client,
)
from ucp.client.resilience import CircuitBreaker
from ucp.core.errors import UCPError
from ucp.core.types import UNSET, UCPResponse
from ucp.jose import Signer
from ucp.protocol.discovery import (
    DEFAULT_AGENT_CAPABILITIES,
    AgentProfile,
    MerchantProfile,
    NegotiatedSession,
    negotiate_session,
    parse_merchant_profile,
)
from ucp.protocol.models import Cart, CatalogItem, Checkout, Order
from ucp.protocol.policy import AllowlistHostPolicy, HostPolicy, SafeHTTPSHostPolicy, clean_url
from ucp.protocol.versions import (
    parse_cart,
    parse_catalog_item,
    parse_checkout,
    parse_messages,
    parse_order,
)
from ucp.transports._http_common import UCPTransport
from ucp.transports.mcp import MCPTransport
from ucp.transports.rest import RESTTransport


def _parse_catalog_list(session: NegotiatedSession, raw: dict[str, Any]) -> tuple[CatalogItem, ...]:
    raw_items = raw.get("products") or raw.get("items") or []
    return tuple(
        parsed
        for entry in (raw_items if isinstance(raw_items, list) else [])
        if isinstance(entry, dict)
        and (parsed := parse_catalog_item(entry, merchant_host=session.merchant_host)) is not None
    )


def _unwrap(raw: dict[str, Any], key: str) -> dict[str, Any]:
    inner = raw.get(key)
    return inner if isinstance(inner, dict) else raw


class CommerceClient:
    """Async UCP client that negotiates capabilities and auto-selects MCP or REST."""

    def __init__(
        self,
        *,
        policy: HostPolicy,
        agent: AgentProfile,
        timeout: float = 15.0,
        profile_ttl_seconds: float = 3600.0,
        clock: Callable[[], float] = time.monotonic,
        http: httpx2.AsyncClient | None = None,
        transports: dict[str, UCPTransport] | None = None,
        signer: Signer | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        extensions: Sequence[ClientExtension] = (),
    ) -> None:
        """`signer`, when given, RFC 9421-signs every request with the agent's profile key."""
        self._policy = policy
        self._agent = agent
        self._extensions = tuple(extensions)
        self._breaker = circuit_breaker
        self._owns_http = http is None
        self._timeout = timeout
        self._http = http or make_guarded_client(timeout=timeout)
        self._transports: dict[str, UCPTransport] = (
            dict(transports)
            if transports is not None
            else {
                "mcp": MCPTransport(self._http, signer=signer),
                "rest": RESTTransport(self._http, signer=signer),
            }
        )
        self._fetcher = SafeProfileFetcher(
            http=self._http,
            timeout=timeout,
            breaker=circuit_breaker,
            max_ttl_seconds=profile_ttl_seconds,
            timer=clock,
        )

    async def __aenter__(self) -> CommerceClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the owned HTTP client if constructed internally."""
        if self._owns_http:
            await self._http.aclose()

    async def discover(self, host: str, *, force_refresh: bool = False) -> MerchantProfile:
        """Fetch, validate, and TTL-cache a merchant's /.well-known/ucp profile."""
        normalized = self._policy.validate_merchant_host(host)
        url = f"https://{normalized}/.well-known/ucp"
        document = await self._fetcher.fetch(url, force_refresh=force_refresh)
        try:
            return parse_merchant_profile(document, merchant_host=normalized, policy=self._policy)
        except UCPError:
            self._fetcher.invalidate(url)
            raise

    async def negotiate(self, host: str) -> NegotiatedSession:
        """Discover a merchant and negotiate capabilities & transport."""
        return negotiate_session(self._agent, await self.discover(host))

    async def _invoke_session(
        self,
        session: NegotiatedSession,
        operation: str,
        payload: dict[str, Any],
        *,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        transport = self._transports.get(session.binding.transport)
        if transport is None:
            raise UCPError(
                f"No transport implementation registered for {session.binding.transport!r}"
            )
        if self._breaker is not None:
            self._breaker.check(session.merchant_host)
        try:
            async with asyncio.timeout(self._timeout):
                raw = await transport.invoke(
                    endpoint=session.binding.endpoint,
                    operation=operation,
                    payload=payload,
                    agent_profile_url=self._agent.profile_url,
                    idempotency_key=idempotency_key,
                )
        except (TimeoutError, httpx2.HTTPError) as exc:
            if self._breaker:
                self._breaker.record_failure(session.merchant_host)
            raise UCPError("Transport failed", code=502) from exc
        except UCPError as exc:
            if self._breaker and (exc.http_status or 0) >= 500:
                self._breaker.record_failure(session.merchant_host)
            raise
        finally:
            if self._breaker:
                self._breaker.cancel_probe(session.merchant_host)
        if self._breaker is not None:
            self._breaker.record_success(session.merchant_host)
        return raw

    async def call_tool(
        self,
        host: str,
        operation: str,
        payload: dict[str, Any],
        *,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Invoke a raw UCP operation over the merchant's negotiated transport."""
        session = await self.negotiate(host)
        return await self._invoke_session(
            session, operation, payload, idempotency_key=idempotency_key
        )

    async def _run[T](
        self,
        host: str,
        operation: str,
        payload: dict[str, Any],
        parse: Callable[[NegotiatedSession, dict[str, Any]], T],
        *,
        idempotency_key: str | None = None,
        require_capability: str | None = None,
    ) -> UCPResponse[T]:
        profile = await self.discover(host)
        session = negotiate_session(self._agent, profile)
        if require_capability is not None and not session.supports(require_capability):
            raise UCPError(f"{session.merchant_host} did not negotiate {require_capability}")
        raw = await self._invoke_session(
            session, operation, payload, idempotency_key=idempotency_key
        )
        for ext in self._extensions:
            try:
                ext.verify_response(operation, raw, profile.signing_keys)
            except UCPError as exc:
                if exc.reason != "key_not_found":
                    raise
                profile = await self.discover(host, force_refresh=True)
                ext.verify_response(operation, raw, profile.signing_keys)
        return UCPResponse(
            data=parse(session, raw),
            version=session.version,
            messages=parse_messages(raw.get("messages")),
        )

    async def search_catalog(
        self,
        host: str,
        query: str,
        *,
        limit: int = 20,
        context: dict[str, Any] | None = None,
        filters: dict[str, Any] | None = None,
        cursor: str | None = None,
    ) -> UCPResponse[tuple[CatalogItem, ...]]:
        """Search a merchant catalog via `search_catalog` / `POST /catalog/search`."""
        catalog: dict[str, Any] = {
            "query": query,
            "pagination": {"cursor": cursor} if cursor else {"limit": limit},
        }
        if context is not None:
            catalog["context"] = context
        if filters is not None:
            catalog["filters"] = filters
        return await self._run(host, "search_catalog", {"catalog": catalog}, _parse_catalog_list)

    async def get_product(
        self,
        host: str,
        product_id: str,
        *,
        selected: list[dict[str, str]] | None = None,
        preferences: list[str] | None = None,
        context: dict[str, Any] | None = None,
    ) -> UCPResponse[CatalogItem | None]:
        """Fetch one product (`get_product` / `POST /catalog/product`)."""
        catalog: dict[str, Any] = {"id": product_id}
        if selected is not None:
            catalog["selected"] = selected
        if preferences is not None:
            catalog["preferences"] = preferences
        if context is not None:
            catalog["context"] = context
        return await self._run(
            host,
            "get_product",
            {"catalog": catalog},
            lambda s, r: parse_catalog_item(_unwrap(r, "product"), merchant_host=s.merchant_host),
        )

    async def lookup_catalog_items(
        self,
        host: str,
        ids: Sequence[str],
        *,
        context: dict[str, Any] | None = None,
        filters: dict[str, Any] | None = None,
    ) -> UCPResponse[tuple[CatalogItem, ...]]:
        """Batch-lookup live catalog products via UCP 2026-08-25 `catalog.ids` envelope."""
        catalog: dict[str, Any] = {"ids": list(ids)}
        if context is not None:
            catalog["context"] = context
        if filters is not None:
            catalog["filters"] = filters
        return await self._run(host, "lookup_catalog", {"catalog": catalog}, _parse_catalog_list)

    async def create_cart(
        self,
        host: str,
        *,
        line_items: list[dict[str, Any]],
        idempotency_key: str | None = None,
    ) -> UCPResponse[Cart]:
        """Create a pre-checkout shopping cart."""
        return await self._run(
            host,
            "create_cart",
            {"cart": {"line_items": line_items}},
            lambda s, r: parse_cart(_unwrap(r, "cart"), merchant_host=s.merchant_host),
            idempotency_key=idempotency_key,
        )

    async def get_cart(self, host: str, cart_id: str) -> UCPResponse[Cart]:
        """Retrieve an existing shopping cart by ID."""
        return await self._run(
            host,
            "get_cart",
            {"id": cart_id},
            lambda s, r: parse_cart(_unwrap(r, "cart"), merchant_host=s.merchant_host),
        )

    async def update_cart(
        self,
        host: str,
        cart_id: str,
        *,
        line_items: Any = UNSET,
        idempotency_key: str | None = None,
    ) -> UCPResponse[Cart]:
        """Update a shopping cart (`UNSET` fields are omitted from the request)."""
        cart: dict[str, Any] = {}
        if line_items is not UNSET:
            cart["line_items"] = line_items
        return await self._run(
            host,
            "update_cart",
            {"id": cart_id, "cart": cart},
            lambda s, r: parse_cart(_unwrap(r, "cart"), merchant_host=s.merchant_host),
            idempotency_key=idempotency_key,
        )

    async def cancel_cart(
        self, host: str, cart_id: str, *, idempotency_key: str | None = None
    ) -> UCPResponse[Cart]:
        """Cancel a shopping cart."""
        return await self._run(
            host,
            "cancel_cart",
            {"id": cart_id},
            lambda s, r: parse_cart(_unwrap(r, "cart"), merchant_host=s.merchant_host),
            idempotency_key=idempotency_key,
        )

    async def create_checkout(
        self,
        host: str,
        *,
        line_items: list[dict[str, Any]],
        buyer: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> UCPResponse[Checkout]:
        """Create a new UCP checkout session."""
        checkout: dict[str, Any] = {"line_items": line_items}
        if buyer is not None:
            checkout["buyer"] = buyer
        return await self._run(
            host,
            "create_checkout",
            {"checkout": checkout},
            lambda s, r: parse_checkout(_unwrap(r, "checkout"), merchant_host=s.merchant_host),
            idempotency_key=idempotency_key,
        )

    async def get_checkout(self, host: str, checkout_id: str) -> UCPResponse[Checkout]:
        """Retrieve the latest state of an existing checkout session."""
        return await self._run(
            host,
            "get_checkout",
            {"id": checkout_id},
            lambda s, r: parse_checkout(_unwrap(r, "checkout"), merchant_host=s.merchant_host),
        )

    async def update_checkout(
        self,
        host: str,
        checkout_id: str,
        *,
        line_items: Any = UNSET,
        buyer: Any = UNSET,
        fulfillment: Any = UNSET,
        version: int | None = None,
        idempotency_key: str | None = None,
    ) -> UCPResponse[Checkout]:
        """Update a checkout session (`UNSET` fields are omitted from the request)."""
        checkout: dict[str, Any] = {}
        if line_items is not UNSET:
            checkout["line_items"] = line_items
        if version is not None:
            checkout["version"] = version
        if buyer is not UNSET:
            checkout["buyer"] = buyer
        if fulfillment is not UNSET:
            checkout["fulfillment"] = fulfillment
        return await self._run(
            host,
            "update_checkout",
            {"id": checkout_id, "checkout": checkout},
            lambda s, r: parse_checkout(_unwrap(r, "checkout"), merchant_host=s.merchant_host),
            idempotency_key=idempotency_key,
        )

    async def complete_checkout(
        self,
        host: str,
        checkout_id: str,
        *,
        payment: dict[str, Any],
        version: int | None = None,
        idempotency_key: str | None = None,
        extension_fields: Mapping[str, Mapping[str, Any]] | None = None,
        require_capability: str | None = None,
    ) -> UCPResponse[Checkout]:
        """Complete a checkout, adding extension blocks (e.g. `ap2`) to the request body."""
        checkout: dict[str, Any] = {
            **{k: dict(v) for k, v in (extension_fields or {}).items()},
            "payment": payment,
        }
        if version is not None:
            checkout["version"] = version
        return await self._run(
            host,
            "complete_checkout",
            {"id": checkout_id, "checkout": checkout},
            lambda s, r: parse_checkout(_unwrap(r, "checkout"), merchant_host=s.merchant_host),
            idempotency_key=idempotency_key,
            require_capability=require_capability,
        )

    async def cancel_checkout(
        self, host: str, checkout_id: str, *, idempotency_key: str | None = None
    ) -> UCPResponse[Checkout]:
        """Cancel an open checkout session."""
        return await self._run(
            host,
            "cancel_checkout",
            {"id": checkout_id},
            lambda s, r: parse_checkout(_unwrap(r, "checkout"), merchant_host=s.merchant_host),
            idempotency_key=idempotency_key,
        )

    async def get_order(self, host: str, order_id: str) -> UCPResponse[Order]:
        """Retrieve a post-checkout UCP Order by ID."""
        return await self._run(
            host,
            "get_order",
            {"id": order_id},
            lambda s, r: parse_order(_unwrap(r, "order"), merchant_host=s.merchant_host),
        )


class MerchantSession:
    """Strongly typed, capability-negotiated handle for one merchant (`UCPClient.connect()`)."""

    def __init__(
        self,
        client: CommerceClient,
        profile: MerchantProfile,
        negotiated: NegotiatedSession | None = None,
    ) -> None:
        self._client = client
        self.profile = profile
        self.host = profile.host
        self.negotiated = negotiated

    @property
    def version(self) -> str:
        """Negotiated UCP protocol version (or merchant profile version if not yet negotiated)."""
        return self.negotiated.version if self.negotiated is not None else self.profile.version

    @property
    def transport(self) -> str | None:
        """Selected transport (`mcp` or `rest`) from capability negotiation."""
        return self.negotiated.binding.transport if self.negotiated is not None else None

    def supports(self, capability: str) -> bool:
        """True if `capability` was negotiated (or, before negotiation, is advertised)."""
        if self.negotiated is not None:
            return self.negotiated.supports(capability)
        return self.profile.supports(capability)

    async def refresh(self) -> MerchantSession:
        """Force-refresh the merchant profile and re-negotiate capabilities."""
        self.profile = await self._client.discover(self.host, force_refresh=True)
        self.negotiated = negotiate_session(self._client._agent, self.profile)
        return self

    async def call_tool(
        self,
        operation: str,
        payload: dict[str, Any],
        *,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Invoke a raw UCP operation against this merchant."""
        return await self._client.call_tool(
            self.host, operation, payload, idempotency_key=idempotency_key
        )

    async def search_catalog(
        self,
        query: str,
        *,
        limit: int = 20,
        context: dict[str, Any] | None = None,
        filters: dict[str, Any] | None = None,
        cursor: str | None = None,
    ) -> UCPResponse[tuple[CatalogItem, ...]]:
        """Search this shop's catalog."""
        return await self._client.search_catalog(
            self.host, query, limit=limit, context=context, filters=filters, cursor=cursor
        )

    async def get_product(
        self,
        product_id: str,
        *,
        selected: list[dict[str, str]] | None = None,
        preferences: list[str] | None = None,
        context: dict[str, Any] | None = None,
    ) -> UCPResponse[CatalogItem | None]:
        """Fetch one product from this shop."""
        return await self._client.get_product(
            self.host, product_id, selected=selected, preferences=preferences, context=context
        )

    async def lookup_catalog_items(
        self,
        ids: Sequence[str],
        *,
        context: dict[str, Any] | None = None,
        filters: dict[str, Any] | None = None,
    ) -> UCPResponse[tuple[CatalogItem, ...]]:
        """Batch-lookup products from this shop."""
        return await self._client.lookup_catalog_items(
            self.host, ids, context=context, filters=filters
        )

    async def create_cart(
        self,
        *,
        line_items: list[dict[str, Any]],
        idempotency_key: str | None = None,
    ) -> UCPResponse[Cart]:
        """Create a shopping cart at this shop."""
        return await self._client.create_cart(
            self.host, line_items=line_items, idempotency_key=idempotency_key
        )

    async def get_cart(self, cart_id: str) -> UCPResponse[Cart]:
        """Retrieve a shopping cart by ID."""
        return await self._client.get_cart(self.host, cart_id)

    async def update_cart(
        self,
        cart_id: str,
        *,
        line_items: Any = UNSET,
        idempotency_key: str | None = None,
    ) -> UCPResponse[Cart]:
        """Update a shopping cart at this shop."""
        return await self._client.update_cart(
            self.host, cart_id, line_items=line_items, idempotency_key=idempotency_key
        )

    async def cancel_cart(
        self, cart_id: str, *, idempotency_key: str | None = None
    ) -> UCPResponse[Cart]:
        """Cancel a shopping cart at this shop."""
        return await self._client.cancel_cart(self.host, cart_id, idempotency_key=idempotency_key)

    async def create_checkout(
        self,
        *,
        line_items: list[dict[str, Any]],
        buyer: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> UCPResponse[Checkout]:
        """Create a checkout session at this shop."""
        return await self._client.create_checkout(
            self.host, line_items=line_items, buyer=buyer, idempotency_key=idempotency_key
        )

    async def get_checkout(self, checkout_id: str) -> UCPResponse[Checkout]:
        """Retrieve a checkout session by ID."""
        return await self._client.get_checkout(self.host, checkout_id)

    async def update_checkout(
        self,
        checkout_id: str,
        *,
        line_items: Any = UNSET,
        buyer: Any = UNSET,
        fulfillment: Any = UNSET,
        version: int | None = None,
        idempotency_key: str | None = None,
    ) -> UCPResponse[Checkout]:
        """Update a checkout session at this shop."""
        return await self._client.update_checkout(
            self.host,
            checkout_id,
            line_items=line_items,
            buyer=buyer,
            fulfillment=fulfillment,
            version=version,
            idempotency_key=idempotency_key,
        )

    async def complete_checkout(
        self,
        checkout_id: str,
        *,
        payment: dict[str, Any],
        version: int | None = None,
        idempotency_key: str | None = None,
        extension_fields: Mapping[str, Mapping[str, Any]] | None = None,
        require_capability: str | None = None,
    ) -> UCPResponse[Checkout]:
        """Complete a checkout session at this shop."""
        return await self._client.complete_checkout(
            self.host,
            checkout_id,
            payment=payment,
            version=version,
            idempotency_key=idempotency_key,
            extension_fields=extension_fields,
            require_capability=require_capability,
        )

    async def cancel_checkout(
        self, checkout_id: str, *, idempotency_key: str | None = None
    ) -> UCPResponse[Checkout]:
        """Cancel a checkout session at this shop."""
        return await self._client.cancel_checkout(
            self.host, checkout_id, idempotency_key=idempotency_key
        )

    async def get_order(self, order_id: str) -> UCPResponse[Order]:
        """Retrieve an order by ID from this shop."""
        return await self._client.get_order(self.host, order_id)


DiscoveredShop = MerchantSession


class UCPClient:
    """Ergonomic agent-role client returning `MerchantSession` handles on `connect()`/`discover()`."""

    def __init__(
        self,
        *,
        agent_profile_url: str,
        policy: HostPolicy | None = None,
        allowed_hosts: Iterable[str] | None = None,
        agent: AgentProfile | None = None,
        timeout: float = 15.0,
        profile_ttl_seconds: float = 3600.0,
        clock: Callable[[], float] = time.monotonic,
        http: httpx2.AsyncClient | None = None,
        transports: dict[str, UCPTransport] | None = None,
        signer: Signer | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        extensions: Sequence[ClientExtension] = (),
    ) -> None:
        resolved_policy: HostPolicy = (
            policy
            if policy is not None
            else (
                AllowlistHostPolicy(allowed_hosts)
                if allowed_hosts is not None
                else SafeHTTPSHostPolicy()
            )
        )
        resolved_agent = agent or AgentProfile(
            profile_url=agent_profile_url,
            supported_capabilities=DEFAULT_AGENT_CAPABILITIES | {ext.name for ext in extensions},
        )
        self.raw = CommerceClient(
            policy=resolved_policy,
            agent=resolved_agent,
            timeout=timeout,
            profile_ttl_seconds=profile_ttl_seconds,
            clock=clock,
            http=http,
            transports=transports,
            signer=signer,
            circuit_breaker=circuit_breaker,
            extensions=extensions,
        )

    async def __aenter__(self) -> UCPClient:
        await self.raw.__aenter__()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.raw.aclose()

    async def aclose(self) -> None:
        """Close the underlying client session."""
        await self.raw.aclose()

    async def connect(
        self, shop_url_or_host: str, *, force_refresh: bool = False
    ) -> MerchantSession:
        """Discover a merchant, negotiate capabilities, and return a `MerchantSession`."""
        host = shop_url_or_host.strip()
        if "://" in host:
            parsed = clean_url(host)
            if parsed.scheme != "https" or not parsed.hostname:
                raise UCPError(f"Shop URL must be HTTPS: {shop_url_or_host!r}")
            host = parsed.hostname
        profile = await self.raw.discover(host, force_refresh=force_refresh)
        negotiated = negotiate_session(self.raw._agent, profile)
        return MerchantSession(self.raw, profile, negotiated)

    async def discover(
        self, shop_url_or_host: str, *, force_refresh: bool = False
    ) -> MerchantSession:
        """Alias for `connect()` returning a `MerchantSession` handle."""
        return await self.connect(shop_url_or_host, force_refresh=force_refresh)
