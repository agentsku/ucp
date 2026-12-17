"""The agent-side UCP client: `UCPClient` discovers merchants, `MerchantSession` talks to one.

    async with UCPClient(agent_profile_url=..., signer=agent_signer) as client:
        shop = await client.connect("shop.example")
        checkout = (await shop.create_checkout(line_items=[...])).data
        done = await shop.pay(checkout, payment=...)

`connect()` validates the merchant host, fetches `/.well-known/ucp` through the SSRF-guarded
fetcher, and negotiates the protocol version, transport and capabilities once; the session then
calls that binding directly, RFC 9421-signing every request with `signer`.
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

import httpx2

from ucp.client.extensions import ClientExtension, PaymentExtension, PaymentPlan
from ucp.client.profile_fetcher import SafeProfileFetcher, make_guarded_client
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

type Parse[T] = Callable[[str, dict[str, Any]], T]


def _unwrap(raw: dict[str, Any], key: str) -> dict[str, Any]:
    inner = raw.get(key)
    return inner if isinstance(inner, dict) else raw


def _catalog_list(host: str, raw: dict[str, Any]) -> tuple[CatalogItem, ...]:
    raw_items = raw.get("products") or raw.get("items") or []
    return tuple(
        parsed
        for entry in (raw_items if isinstance(raw_items, list) else [])
        if isinstance(entry, dict)
        and (parsed := parse_catalog_item(entry, merchant_host=host)) is not None
    )


def _cart(host: str, raw: dict[str, Any]) -> Cart:
    return parse_cart(_unwrap(raw, "cart"), merchant_host=host)


def _checkout(host: str, raw: dict[str, Any]) -> Checkout:
    return parse_checkout(_unwrap(raw, "checkout"), merchant_host=host)


def _document(_host: str, raw: dict[str, Any]) -> dict[str, Any]:
    return raw


def payment_idempotency_key(checkout: Checkout) -> str:
    """A deterministic completion key: retrying `pay()` for the same offer (same id and
    version) after a timeout is deduplicated by the merchant instead of charging again."""
    digest = hashlib.sha256(f"{checkout.id}\x00{checkout.version}".encode()).hexdigest()
    return f"pay_{digest[:32]}"


class UCPClient:
    """Agent-role UCP client. Use `connect()` to get a `MerchantSession` for one merchant."""

    def __init__(
        self,
        *,
        agent_profile_url: str,
        signer: Signer | None = None,
        policy: HostPolicy | None = None,
        allowed_hosts: Iterable[str] | None = None,
        agent: AgentProfile | None = None,
        timeout: float = 15.0,
        profile_ttl_seconds: float = 3600.0,
        clock: Callable[[], float] = time.monotonic,
        http: httpx2.AsyncClient | None = None,
        transports: Mapping[str, UCPTransport] | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        extensions: Sequence[ClientExtension] = (),
    ) -> None:
        """`signer` RFC 9421-signs every request with the key published in the agent profile.

        Without `policy`, `allowed_hosts` restricts merchants to an allowlist; otherwise any
        public HTTPS host passes `SafeHTTPSHostPolicy`.
        """
        self._policy: HostPolicy = policy or (
            AllowlistHostPolicy(allowed_hosts)
            if allowed_hosts is not None
            else SafeHTTPSHostPolicy()
        )
        self.extensions: tuple[ClientExtension, ...] = tuple(extensions)
        self.agent = agent or AgentProfile(
            profile_url=agent_profile_url,
            supported_capabilities=DEFAULT_AGENT_CAPABILITIES
            | {ext.name for ext in self.extensions},
        )
        self._breaker = circuit_breaker
        self._timeout = timeout
        self._owns_http = http is None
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

    async def __aenter__(self) -> UCPClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the HTTP client if this client created it."""
        if self._owns_http:
            await self._http.aclose()

    async def profile(self, host: str, *, force_refresh: bool = False) -> MerchantProfile:
        """Fetch, validate and cache a merchant's `/.well-known/ucp` profile."""
        normalized = self._policy.validate_merchant_host(host)
        url = f"https://{normalized}/.well-known/ucp"
        document = await self._fetcher.fetch(url, force_refresh=force_refresh)
        try:
            return parse_merchant_profile(document, merchant_host=normalized, policy=self._policy)
        except UCPError:
            self._fetcher.invalidate(url)
            raise

    async def connect(
        self, shop_url_or_host: str, *, force_refresh: bool = False
    ) -> MerchantSession:
        """Discover a merchant, negotiate with it, and return its `MerchantSession`."""
        host = shop_url_or_host.strip()
        if "://" in host:
            parsed = clean_url(host)
            if parsed.scheme != "https" or not parsed.hostname:
                raise UCPError(f"Shop URL must be HTTPS: {shop_url_or_host!r}")
            host = parsed.hostname
        profile = await self.profile(host, force_refresh=force_refresh)
        return MerchantSession(self, profile, negotiate_session(self.agent, profile))

    discover = connect

    async def _invoke(
        self,
        negotiated: NegotiatedSession,
        operation: str,
        payload: dict[str, Any],
        *,
        idempotency_key: str | None,
    ) -> dict[str, Any]:
        host = negotiated.merchant_host
        transport = self._transports.get(negotiated.binding.transport)
        if transport is None:
            raise UCPError(
                f"No transport implementation registered for {negotiated.binding.transport!r}"
            )
        if self._breaker is not None:
            self._breaker.check(host)
        try:
            async with asyncio.timeout(self._timeout):
                raw = await transport.invoke(
                    endpoint=negotiated.binding.endpoint,
                    operation=operation,
                    payload=payload,
                    agent_profile_url=self.agent.profile_url,
                    idempotency_key=idempotency_key,
                )
        except (TimeoutError, httpx2.HTTPError) as exc:
            if self._breaker:
                self._breaker.record_failure(host)
            raise UCPError("Transport failed", code=502) from exc
        except UCPError as exc:
            if self._breaker and (exc.http_status or 0) >= 500:
                self._breaker.record_failure(host)
            raise
        finally:
            if self._breaker:
                self._breaker.cancel_probe(host)
        if self._breaker is not None:
            self._breaker.record_success(host)
        return raw


class MerchantSession:
    """A negotiated, typed handle on one merchant (from `UCPClient.connect()`)."""

    def __init__(
        self, client: UCPClient, profile: MerchantProfile, negotiated: NegotiatedSession
    ) -> None:
        self._client = client
        self.profile = profile
        self.host = profile.host
        self.negotiated = negotiated

    @property
    def version(self) -> str:
        """The negotiated UCP protocol version."""
        return self.negotiated.version

    @property
    def transport(self) -> str:
        """The negotiated transport (`mcp` or `rest`)."""
        return self.negotiated.binding.transport

    def supports(self, capability: str) -> bool:
        """True if `capability` was negotiated with this merchant."""
        return self.negotiated.supports(capability)

    async def refresh(self) -> MerchantSession:
        """Re-fetch the merchant profile (e.g. after key rotation) and re-negotiate."""
        self.profile = await self._client.profile(self.host, force_refresh=True)
        self.negotiated = negotiate_session(self._client.agent, self.profile)
        return self

    async def _run[T](
        self,
        operation: str,
        payload: dict[str, Any],
        parse: Parse[T],
        *,
        idempotency_key: str | None = None,
        require_capability: str | None = None,
    ) -> UCPResponse[T]:
        if require_capability is not None and not self.supports(require_capability):
            raise UCPError(f"{self.host} did not negotiate {require_capability}")
        raw = await self._client._invoke(
            self.negotiated, operation, payload, idempotency_key=idempotency_key
        )
        for ext in self._client.extensions:
            try:
                ext.verify_response(operation, raw, self.profile.signing_keys)
            except UCPError as exc:
                if exc.reason != "key_not_found":
                    raise
                await self.refresh()  # BUG-07: one refresh of /.well-known/ucp on rotation
                ext.verify_response(operation, raw, self.profile.signing_keys)
        return UCPResponse(
            data=parse(self.host, raw),
            version=self.version,
            messages=parse_messages(raw.get("messages")),
        )

    async def call_tool(
        self, operation: str, payload: dict[str, Any], *, idempotency_key: str | None = None
    ) -> dict[str, Any]:
        """Invoke a raw UCP operation and return the merchant's JSON (extensions still verify)."""
        response = await self._run(operation, payload, _document, idempotency_key=idempotency_key)
        return response.data

    # -- Catalog ------------------------------------------------------------------------------

    async def search_catalog(
        self,
        query: str,
        *,
        limit: int = 20,
        context: dict[str, Any] | None = None,
        filters: dict[str, Any] | None = None,
        cursor: str | None = None,
    ) -> UCPResponse[tuple[CatalogItem, ...]]:
        """Search the catalog (`search_catalog` / `POST /catalog/search`)."""
        catalog: dict[str, Any] = {
            "query": query,
            "pagination": {"cursor": cursor} if cursor else {"limit": limit},
        }
        if context is not None:
            catalog["context"] = context
        if filters is not None:
            catalog["filters"] = filters
        return await self._run("search_catalog", {"catalog": catalog}, _catalog_list)

    async def get_product(
        self,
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
            "get_product",
            {"catalog": catalog},
            lambda host, raw: parse_catalog_item(_unwrap(raw, "product"), merchant_host=host),
        )

    async def lookup_catalog_items(
        self,
        ids: Sequence[str],
        *,
        context: dict[str, Any] | None = None,
        filters: dict[str, Any] | None = None,
    ) -> UCPResponse[tuple[CatalogItem, ...]]:
        """Batch-lookup products by ID (`lookup_catalog`)."""
        catalog: dict[str, Any] = {"ids": list(ids)}
        if context is not None:
            catalog["context"] = context
        if filters is not None:
            catalog["filters"] = filters
        return await self._run("lookup_catalog", {"catalog": catalog}, _catalog_list)

    # -- Cart ---------------------------------------------------------------------------------

    async def create_cart(
        self, *, line_items: list[dict[str, Any]], idempotency_key: str | None = None
    ) -> UCPResponse[Cart]:
        """Create a pre-checkout cart."""
        return await self._run(
            "create_cart",
            {"cart": {"line_items": line_items}},
            _cart,
            idempotency_key=idempotency_key,
        )

    async def get_cart(self, cart_id: str) -> UCPResponse[Cart]:
        """Fetch a cart."""
        return await self._run("get_cart", {"id": cart_id}, _cart)

    async def update_cart(
        self, cart_id: str, *, line_items: Any = UNSET, idempotency_key: str | None = None
    ) -> UCPResponse[Cart]:
        """Update a cart (`UNSET` fields are omitted)."""
        cart: dict[str, Any] = {} if line_items is UNSET else {"line_items": line_items}
        return await self._run(
            "update_cart", {"id": cart_id, "cart": cart}, _cart, idempotency_key=idempotency_key
        )

    async def cancel_cart(
        self, cart_id: str, *, idempotency_key: str | None = None
    ) -> UCPResponse[Cart]:
        """Cancel a cart."""
        return await self._run(
            "cancel_cart", {"id": cart_id}, _cart, idempotency_key=idempotency_key
        )

    # -- Checkout -----------------------------------------------------------------------------

    async def create_checkout(
        self,
        *,
        line_items: list[dict[str, Any]],
        buyer: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> UCPResponse[Checkout]:
        """Create a checkout session."""
        checkout: dict[str, Any] = {"line_items": line_items}
        if buyer is not None:
            checkout["buyer"] = buyer
        return await self._run(
            "create_checkout",
            {"checkout": checkout},
            _checkout,
            idempotency_key=idempotency_key,
        )

    async def get_checkout(self, checkout_id: str) -> UCPResponse[Checkout]:
        """Fetch the latest state of a checkout."""
        return await self._run("get_checkout", {"id": checkout_id}, _checkout)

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
        """Update a checkout (`UNSET` fields are omitted)."""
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
            "update_checkout",
            {"id": checkout_id, "checkout": checkout},
            _checkout,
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
        """Complete a checkout, adding extension blocks (e.g. `ap2`) to the request body."""
        checkout: dict[str, Any] = {
            **{k: dict(v) for k, v in (extension_fields or {}).items()},
            "payment": payment,
        }
        if version is not None:
            checkout["version"] = version
        return await self._run(
            "complete_checkout",
            {"id": checkout_id, "checkout": checkout},
            _checkout,
            idempotency_key=idempotency_key,
            require_capability=require_capability,
        )

    async def cancel_checkout(
        self, checkout_id: str, *, idempotency_key: str | None = None
    ) -> UCPResponse[Checkout]:
        """Cancel a checkout."""
        return await self._run(
            "cancel_checkout", {"id": checkout_id}, _checkout, idempotency_key=idempotency_key
        )

    async def pay(
        self,
        checkout: Checkout | str,
        *,
        payment: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
        **options: Any,
    ) -> UCPResponse[Checkout]:
        """Complete a checkout in one call.

        Refreshes the checkout, requires `ready_for_complete`, and lets the negotiated
        `PaymentExtension` that governs it (for example AP2) build the payment and its
        extension fields from `options`. Otherwise `payment` is sent as given. The completion
        uses a deterministic idempotency key, so retrying the same offer cannot charge twice.
        """
        current = (
            await self.get_checkout(checkout if isinstance(checkout, str) else checkout.id)
        ).data
        if current.status != "ready_for_complete":
            raise UCPError(
                f"Checkout is {current.status}, not ready for payment",
                code=409,
                reason="requires_escalation"
                if current.status == "requires_escalation"
                else "checkout_not_ready",
            )
        plans: list[tuple[PaymentExtension, PaymentPlan]] = []
        for ext in self._client.extensions:
            if isinstance(ext, PaymentExtension) and self.supports(ext.name):
                plan = await ext.prepare_payment(self, current, options)
                if plan is not None:
                    plans.append((ext, plan))
        if len(plans) > 1:
            raise UCPError("More than one payment extension claimed the checkout")
        if not plans and (payment is None or options):
            raise UCPError(
                "pay() needs `payment` (or options a negotiated payment extension accepts)"
            )
        ext, plan = plans[0] if plans else (None, None)
        try:
            result = await self.complete_checkout(
                current.id,
                payment=plan.payment if plan else payment or {},
                version=current.version,
                extension_fields=plan.extension_fields if plan else None,
                idempotency_key=idempotency_key or payment_idempotency_key(current),
                require_capability=ext.name if ext else None,
            )
        except UCPError as exc:
            if ext and plan:
                await ext.payment_settled(plan, result=None, error=exc)
            raise
        if ext and plan:
            await ext.payment_settled(plan, result=result.data, error=None)
        return result

    # -- Order, Location, Ask -----------------------------------------------------------------

    async def get_order(self, order_id: str) -> UCPResponse[Order]:
        """Fetch an order."""
        return await self._run(
            "get_order",
            {"id": order_id},
            lambda host, raw: parse_order(_unwrap(raw, "order"), merchant_host=host),
        )

    async def search_locations(self, **request: Any) -> UCPResponse[dict[str, Any]]:
        """Search the merchant's locations (`LocationSearchRequest` fields as keywords)."""
        return await self._run(
            "search_locations",
            {"location": request},
            _document,
            require_capability="dev.ucp.common.location.search",
        )

    async def lookup_locations(
        self, ids: Sequence[str], **request: Any
    ) -> UCPResponse[dict[str, Any]]:
        """Look up locations by ID."""
        return await self._run(
            "lookup_locations",
            {"location": {"ids": list(ids), **request}},
            _document,
            require_capability="dev.ucp.common.location.lookup",
        )

    async def ask(self, query: str, **request: Any) -> UCPResponse[dict[str, Any]]:
        """Ask the merchant a question (read-only: the answer is never evidence of an action)."""
        return await self._run(
            "ask_business",
            {"ask": {"query": query, **request}},
            _document,
            require_capability="dev.ucp.common.ask",
        )


__all__ = ["MerchantSession", "UCPClient", "payment_idempotency_key"]
