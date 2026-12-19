"""Phase 4: the consolidated client, one-call `pay()`, and profile-fetch hardening."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import replace
from typing import Any

import httpx2
import pytest

from ucp import MerchantApp, RequestContext
from ucp.client import (
    MerchantSession,
    PaymentExtension,
    PaymentPlan,
    SafeProfileFetcher,
    UCPClient,
    payment_idempotency_key,
)
from ucp.core import UCPError
from ucp.protocol.discovery import DEFAULT_AGENT_CAPABILITIES, AgentProfile
from ucp.protocol.models import Checkout
from ucp.server import SlidingWindowRateLimiter
from ucp.testing import (
    FakeAgentIdentity,
    FakeCatalogPort,
    FakeCheckoutPort,
    FakeIdempotencyStore,
    FakeOrderPort,
    FakePaymentPort,
    StaticProfileFetcher,
    fake_payment,
)
from ucp.transports import RESTTransport

BASE = "https://shop.example"
LINE = [{"item": {"id": "sku-sneakers-42"}, "quantity": 1}]
COMMON = {
    "dev.ucp.common.location.search": [{"version": "2026-08-25"}],
    "dev.ucp.common.location.lookup": [{"version": "2026-08-25"}],
    "dev.ucp.common.ask": [{"version": "2026-08-25"}],
}


class Planner:
    """Toy `PaymentExtension` that claims every checkout and records the outcome."""

    def __init__(self, name: str = "com.example.planner") -> None:
        self._name = name
        self.settled: list[tuple[str | None, int | None]] = []

    @property
    def name(self) -> str:
        return self._name

    def verify_response(
        self, operation: str, raw: Mapping[str, Any], signing_keys: Sequence[Mapping[str, Any]]
    ) -> None:
        return None

    async def prepare_payment(
        self, session: MerchantSession, checkout: Checkout, options: Mapping[str, Any]
    ) -> PaymentPlan | None:
        return PaymentPlan(payment=fake_payment(str(options.get("label", "t"))), state="s")

    async def payment_settled(self, plan, *, result, error) -> None:
        self.settled.append(
            (result.status if result else None, error.http_status if error else None)
        )


def _merchant(agent: FakeAgentIdentity, *, extra_caps: dict | None = None, **kwargs: Any):
    doc = agent.profile_document()
    doc["ucp"]["capabilities"].update(extra_caps or {})
    catalog = FakeCatalogPort()
    app = MerchantApp(
        base_url=BASE,
        profile_fetcher=StaticProfileFetcher({agent.profile_url: doc}),
        idempotency=FakeIdempotencyStore(),
        catalog=catalog,
        checkout=FakeCheckoutPort(catalog),
        order=FakeOrderPort(),
        payment=kwargs.pop("payment", FakePaymentPort()),
        **kwargs,
    )
    return app


@asynccontextmanager
async def _session(app, identity, *, negotiate: Sequence[str] = (), **client_kwargs: Any):
    """Simulate a merchant that also negotiated these toy capabilities."""
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as http:
        client = UCPClient(
            agent_profile_url=identity.profile_url,
            signer=identity.key,
            allowed_hosts=["shop.example"],
            http=http,
            **client_kwargs,
        )
        shop = await client.connect("https://shop.example")
        if negotiate:
            extra = {name: shop.version for name in negotiate}
            shop.negotiated = replace(
                shop.negotiated, capabilities=frozendict({**shop.negotiated.capabilities, **extra})
            )
        yield shop


async def test_pay_completes_with_a_deterministic_idempotency_key():
    """Options nobody accepts."""
    agent = FakeAgentIdentity.create()
    payments = FakePaymentPort()
    async with _session(_merchant(agent, payment=payments), agent) as shop:
        checkout = (await shop.checkouts.create(line_items=LINE)).data
        done = await shop.checkouts.pay(checkout, payment=fake_payment())
        assert done.data.status == "completed" and len(payments._records) == 1
        assert payment_idempotency_key(checkout) != payment_idempotency_key(
            checkout.model_copy(update={"version": (checkout.version or 0) + 1})
        )
        with pytest.raises(UCPError, match="needs `payment`"):
            await shop.checkouts.pay((await shop.checkouts.create(line_items=LINE)).data.id)
        fresh = (await shop.checkouts.create(line_items=LINE)).data
        with pytest.raises(UCPError, match="needs `payment`"):
            await shop.checkouts.pay(fresh.id, payment=fake_payment(), unknown_option=1)


async def test_payment_extensions_plan_and_learn_the_outcome():
    """Not negotiated with the merchant: the extension never runs."""
    agent = FakeAgentIdentity.create()
    planner = Planner()
    assert isinstance(planner, PaymentExtension)
    async with _session(_merchant(agent), agent, extensions=[planner]) as shop:
        assert not shop.supports(planner.name)
        with pytest.raises(UCPError, match="needs `payment`"):
            await shop.checkouts.pay((await shop.checkouts.create(line_items=LINE)).data)

    async with _session(
        _merchant(agent), agent, extensions=[planner], negotiate=[planner.name]
    ) as shop:
        done = await shop.checkouts.pay(
            (await shop.checkouts.create(line_items=LINE)).data, label="t1"
        )
        assert done.data.status == "completed"
    assert planner.settled == [("completed", None)]

    other = Planner("com.example.other")
    async with _session(
        _merchant(agent),
        agent,
        extensions=[planner, other],
        negotiate=[planner.name, other.name],
    ) as shop:
        with pytest.raises(UCPError, match="More than one payment extension"):
            await shop.checkouts.pay((await shop.checkouts.create(line_items=LINE)).data)

    declining = _merchant(agent, payment=FakePaymentPort(mode="fail"))
    async with _session(declining, agent, extensions=[planner], negotiate=[planner.name]) as shop:
        with pytest.raises(UCPError):
            await shop.checkouts.pay((await shop.checkouts.create(line_items=LINE)).data)
    assert planner.settled[-1] == (None, 402)


async def test_session_calls_location_and_ask():
    """The default agent profile does not declare the common capabilities."""
    agent = FakeAgentIdentity.create()

    class Locations:
        async def search(self, request: dict, ctx: RequestContext) -> dict:
            return {"locations": [{"id": "loc_1", "name": "Downtown"}]}

        async def lookup(self, request: dict, ctx: RequestContext) -> dict:
            return {"locations": [{"id": "loc_1", "name": "Downtown", "inputs": [{"id": "loc_1"}]}]}

    class Answers:
        async def ask(self, request: dict, ctx: RequestContext) -> dict:
            return {"answer": {"plain": "Until 9pm"}}

    app = _merchant(agent, extra_caps=COMMON, location=Locations(), ask=Answers())
    async with _session(app, agent) as shop:
        with pytest.raises(UCPError, match="did not negotiate"):
            await shop.business.ask("Open late?")
    declared = AgentProfile(
        profile_url=agent.profile_url,
        supported_capabilities=DEFAULT_AGENT_CAPABILITIES | set(COMMON),
    )
    async with _session(app, agent, agent=declared) as shop:
        assert (await shop.locations.search(query="downtown")).data["locations"][0]["id"] == "loc_1"
        assert (await shop.locations.lookup(["loc_1"])).data["locations"]
        assert (await shop.business.ask("Open late?")).data["answer"]["plain"] == "Until 9pm"


async def test_profile_fetches_have_a_per_host_budget_but_cache_hits_do_not():
    """Checks, in order:

    - One cached URL: served from cache, never limited.
    - Random paths on one host: budget exhausted.
    - Other hosts unaffected.
    """
    calls = 0

    def handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        return httpx2.Response(200, json={"n": calls}, headers={"cache-control": "max-age=60"})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as http:
        fetcher = SafeProfileFetcher(http=http, max_misses_per_host=2)
        for _ in range(5):
            await fetcher.fetch("https://agent.example/.well-known/ucp")
        await fetcher.fetch("https://agent.example/a")
        with pytest.raises(UCPError) as error:
            await fetcher.fetch("https://agent.example/b")
        assert error.value.reason == "rate_limited" and error.value.http_status == 429
        await fetcher.fetch("https://other.example/.well-known/ucp")
    assert calls == 3


async def test_server_rate_limits_by_caller_host():
    """Checks, in order:

    - Rotating the profile path does not mint a fresh rate-limit bucket.
    - Unknown profile, but it still counted.
    """
    agent = FakeAgentIdentity.create()
    limiter = SlidingWindowRateLimiter(max_requests=2)
    app = _merchant(agent, rate_limiter=limiter)
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as http:
        transport = RESTTransport(http, signer=agent.key, max_retries=0)
        for n in range(3):
            call = transport.invoke(
                endpoint=f"{BASE}/ucp",
                operation="search_catalog",
                payload={"catalog": {"query": "x"}},
                agent_profile_url=f"https://agent.example/p{n}",
            )
            if n < 2:
                with pytest.raises(UCPError):
                    await call
            else:
                with pytest.raises(UCPError) as error:
                    await call
                assert error.value.http_status == 429
