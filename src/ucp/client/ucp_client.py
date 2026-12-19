"""The agent-side UCP client: `UCPClient` discovers merchants, `MerchantSession` talks to one.

    async with UCPClient(agent_profile_url=..., signer=agent_signer) as client:
        shop = await client.connect("shop.example")
        checkout = (await shop.checkouts.create(line_items=[...])).data
        done = await shop.checkouts.pay(checkout, payment=...)

`connect()` validates the merchant host, fetches `/.well-known/ucp` through the SSRF-guarded
fetcher, and negotiates the protocol version, transport and capabilities once; the session then
calls that binding directly, RFC 9421-signing every request with `signer`.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

import httpx2

from ucp.client.capabilities import (
    BusinessClient,
    CartClient,
    CatalogClient,
    CheckoutClient,
    LocationClient,
    OrderClient,
    Parse,
    document,
    payment_idempotency_key,
)
from ucp.client.extensions import ClientExtension
from ucp.client.profile_fetcher import SafeProfileFetcher, make_guarded_client
from ucp.client.resilience import CircuitBreaker
from ucp.core.errors import UCPError
from ucp.core.types import Page, UCPResponse
from ucp.jose import Signer
from ucp.protocol.discovery import (
    DEFAULT_AGENT_CAPABILITIES,
    AgentProfile,
    MerchantProfile,
    NegotiatedSession,
    negotiate_session,
    parse_merchant_profile,
)
from ucp.protocol.policy import AllowlistHostPolicy, HostPolicy, SafeHTTPSHostPolicy, clean_url
from ucp.protocol.versions import (
    parse_messages,
    parse_policies,
)
from ucp.transports._http_common import UCPTransport
from ucp.transports.mcp import MCPTransport
from ucp.transports.rest import RESTTransport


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
    """A negotiated, typed handle on one merchant (from `UCPClient.connect()`).

    Each capability has its own client: `catalog`, `carts`, `checkouts` (with `pay()`),
    `orders`, `locations` and `business` (Ask). They all run through `run`, which invokes an
    operation on the negotiated binding and verifies the response with every client extension.
    """

    def __init__(
        self, client: UCPClient, profile: MerchantProfile, negotiated: NegotiatedSession
    ) -> None:
        """A session on the merchant `profile` describes, negotiated as `negotiated`."""
        self._client = client
        self.profile = profile
        self.host = profile.host
        self.negotiated = negotiated
        self.catalog = CatalogClient(self)
        self.carts = CartClient(self)
        self.checkouts = CheckoutClient(self, client.extensions)
        self.orders = OrderClient(self)
        self.locations = LocationClient(self)
        self.business = BusinessClient(self)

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

    async def run[T](
        self,
        operation: str,
        payload: dict[str, Any],
        parse: Parse[T],
        *,
        idempotency_key: str | None = None,
        require_capability: str | None = None,
    ) -> UCPResponse[T]:
        """Invoke `operation`, verify the response with every extension, and parse it.

        If an extension reports `key_not_found`, the merchant profile is refreshed once (key
        rotation, BUG-07) and verification is retried.
        """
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
                await self.refresh()
                ext.verify_response(operation, raw, self.profile.signing_keys)
        return UCPResponse(
            data=parse(self.host, raw),
            version=self.version,
            messages=parse_messages(raw.get("messages")),
            page=Page.parse(raw.get("pagination")),
            policies=parse_policies(raw.get("policies")),
        )

    async def call_tool(
        self, operation: str, payload: dict[str, Any], *, idempotency_key: str | None = None
    ) -> dict[str, Any]:
        """Invoke a raw UCP operation and return the merchant's JSON (extensions still verify)."""
        response = await self.run(operation, payload, document, idempotency_key=idempotency_key)
        return response.data


__all__ = ["MerchantSession", "UCPClient", "payment_idempotency_key"]
