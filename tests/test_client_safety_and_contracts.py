from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from typing import Any

import httpcore2
import httpx2
import pytest

from ucp.client import CircuitBreaker, SafeHTTPSHostPolicy, SafeProfileFetcher
from ucp.core import CircuitOpenError, FakeClock, RequestContext, UCPError
from ucp.jose import LocalSigner
from ucp.server import KeyRing
from ucp.testing import (
    FakeCatalogPort,
    FakeCheckoutPort,
    assert_catalog_port_contract,
    assert_checkout_port_contract,
    assert_idempotency_store_contract,
    assert_signer_contract,
)
from ucp.testing.stores import FakeIdempotencyStore


async def test_safe_profile_fetcher_ssrf_cache_and_circuit_breaker() -> None:
    """Checks, in order:

    - Blocks non-HTTPS and private/link-local/IPv4-mapped/CGNAT DNS resolutions.
    - Redirects blocked.
    - Oversized body blocked while streaming.
    - Valid fetch cached per Cache-Control max-age=60 and bounded TinyLFU.
    - Redirect + huge + 1 cached agent fetch.
    - Bounded eviction when exceeding max_cache_entries=2.
    - Repeated failures trip circuit breaker, then recover with single-probe gating.
    - Half-open allows one probe and rejects concurrent callers until resolved.
    """
    clk = FakeClock(1000.0)
    breaker = CircuitBreaker(failure_threshold=2, recovery_timeout_seconds=30.0, clock=clk)
    hits = 0

    def handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal hits
        hits += 1
        if request.url.path == "/redirect":
            return httpx2.Response(302, headers={"Location": "https://127.0.0.1/"})
        if request.url.path == "/huge":
            return httpx2.Response(200, content=b"x" * 1000)
        if request.url.path == "/fail":
            return httpx2.Response(500)
        return httpx2.Response(
            200,
            json={"keys": []},
            headers={"Cache-Control": "max-age=60"},
        )

    def public_dns(host: str, port: int) -> list[str]:
        del port
        if host == "private.example":
            return ["127.0.0.1"]
        if host == "metadata.example":
            return ["169.254.169.254"]
        if host == "mapped.example":
            return ["::ffff:127.0.0.1"]
        if host == "cgnat.example":
            return ["100.64.0.1"]
        return ["93.184.216.34"]

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as http:
        fetcher = SafeProfileFetcher(
            http=http,
            max_bytes=500,
            max_ttl_seconds=120.0,
            max_cache_entries=2,
            clock=clk,
            resolver=public_dns,
            breaker=breaker,
        )
        with pytest.raises(UCPError, match="clean HTTPS"):
            await fetcher.fetch("http://shop.example/.well-known/ucp")
        with pytest.raises(UCPError, match="forbidden non-public IP"):
            await fetcher.fetch("https://private.example/.well-known/ucp")
        with pytest.raises(UCPError, match="forbidden non-public IP"):
            await fetcher.fetch("https://metadata.example/.well-known/ucp")
        with pytest.raises(UCPError, match="forbidden non-public IP"):
            await fetcher.fetch("https://mapped.example/.well-known/ucp")
        with pytest.raises(UCPError, match="forbidden non-public IP"):
            await fetcher.fetch("https://cgnat.example/.well-known/ucp")

        with pytest.raises(UCPError, match="Redirects are not permitted"):
            await fetcher.fetch("https://redir.example/redirect")

        with pytest.raises(UCPError, match="byte limit"):
            await fetcher.fetch("https://huge.example/huge")

        doc = await fetcher.fetch("https://agent.example/.well-known/ucp")
        assert doc == {"keys": []}
        clk.advance(59.0)
        await fetcher.fetch("https://agent.example/.well-known/ucp")
        assert hits == 3
        clk.advance(2.0)
        await fetcher.fetch("https://agent.example/.well-known/ucp")
        assert hits == 4

        await fetcher.fetch("https://agent2.example/.well-known/ucp")
        await fetcher.fetch("https://agent3.example/.well-known/ucp")
        fetcher._cache.run_pending_tasks()
        assert (
            sum(
                fetcher._cache.get(f"https://{h}/.well-known/ucp") is not None
                for h in ("agent.example", "agent2.example", "agent3.example")
            )
            == 2
        )

        for _ in range(2):
            with pytest.raises(UCPError):
                await fetcher.fetch("https://flaky.example/fail")
        assert breaker.is_open("flaky.example")
        with pytest.raises(CircuitOpenError):
            await fetcher.fetch("https://flaky.example/fail")
        clk.advance(31.0)
        assert not breaker.is_open("flaky.example")

        breaker.check("flaky.example")
        with pytest.raises(CircuitOpenError):
            breaker.check("flaky.example")
        breaker.record_failure("flaky.example")
        assert breaker.is_open("flaky.example")


async def test_ssrf_guarded_backend_and_outbox_ssrf_defense() -> None:
    """Outbox blocks non-HTTPS / private destination URLs."""
    from ucp.client.profile_fetcher import _SSRFGuardedBackend
    from ucp.server import OutboxEvent, dispatch_outbox
    from ucp.testing.stores import FakeOutboxStore

    connected: list[tuple[str, int]] = []

    class FakeBackend(httpcore2.AsyncNetworkBackend):
        async def connect_tcp(
            self,
            host: str,
            port: int,
            timeout: float | None = None,  # noqa: ASYNC109 - httpcore2 backend interface
            local_address: str | None = None,
            socket_options: Any = None,
        ) -> Any:
            del timeout, local_address, socket_options
            connected.append((host, port))
            return object()

    def resolver(host: str, port: int) -> list[str]:
        del port
        return ["127.0.0.1"] if host == "rebind.example" else ["93.184.216.34"]

    backend = _SSRFGuardedBackend(resolver, inner=FakeBackend())
    await backend.connect_tcp("public.example", 443)
    assert connected == [("93.184.216.34", 443)]
    with pytest.raises(UCPError, match="forbidden non-public IP"):
        await backend.connect_tcp("rebind.example", 443)

    outbox = FakeOutboxStore()
    await outbox.enqueue(
        OutboxEvent(
            event_id="evt-ssrf",
            destination_url="https://127.0.0.1/hook",
            payload={"id": "ord-1"},
            created_at=1.0,
        )
    )
    ks = KeyRing(LocalSigner.generate(kid="wh-ssrf"))
    async with httpx2.AsyncClient(
        transport=httpx2.MockTransport(lambda _r: httpx2.Response(200))
    ) as http:
        assert await dispatch_outbox(outbox, http=http, signer=ks) == 0
        assert (await outbox.pending())[0].attempts == 1


async def test_retry_transport_error_http_date_and_streaming_body_limit() -> None:
    """Checks, in order:

    - HTTP-date Retry-After parsing and invalid fallback.
    - Retries transient TransportError then succeeds.
    - Streaming ASGI body cap aborts before reading remaining chunks.
    """
    from ucp.transports._http_common import _retry_after, _send_with_retry

    future = format_datetime(datetime.now(UTC) + timedelta(seconds=10), usegmt=True)
    delay = _retry_after(httpx2.Response(429, headers={"Retry-After": future}))
    assert delay is not None and 0.0 <= delay <= 10.0
    assert _retry_after(httpx2.Response(429, headers={"Retry-After": "not-a-date"})) is None

    calls = 0
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    async def flaky_send() -> httpx2.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise httpx2.ConnectError("transient")
        return httpx2.Response(200)

    resp = await _send_with_retry(flaky_send, max_retries=2, backoff_base=0.1, sleep=fake_sleep)
    assert resp.status_code == 200
    assert len(slept) == 1 and 0 <= slept[0] <= 0.1

    from ucp.server.pipeline import PipelineConfig, RequestPipeline
    from ucp.testing import create_fake_shop
    from ucp.transports import rest

    shop = create_fake_shop()
    app = rest.create_app(
        shop, pipeline=RequestPipeline(shop, config=PipelineConfig(max_body_bytes=5))
    )

    async def body():
        yield b"123456"
        pytest.fail("Read past body limit")

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as client:
        for content in (body(), b"123456"):
            response = await client.post("https://shop.example/ucp/carts", content=content)
            assert response.status_code == 413
            assert response.json()["messages"][0]["code"] == "payload_too_large"


def test_safe_https_host_policy() -> None:
    policy = SafeHTTPSHostPolicy()
    assert policy.validate_merchant_host("https://Shop.Example") == "shop.example"
    assert (
        policy.validate_service_endpoint(
            "https://api.shop.example/mcp", merchant_host="www.shop.example"
        )
        == "https://api.shop.example/mcp"
    )
    with pytest.raises(UCPError):
        policy.validate_merchant_host("127.0.0.1")
    with pytest.raises(UCPError):
        policy.validate_merchant_host("localhost")
    with pytest.raises(UCPError):
        policy.validate_service_endpoint("https://evil.example/mcp", merchant_host="shop.example")


async def test_adapter_contract_suites() -> None:
    ctx = RequestContext(caller_profile_url="https://agent.example")
    catalog = FakeCatalogPort()
    await assert_catalog_port_contract(catalog, ctx)
    await assert_checkout_port_contract(
        FakeCheckoutPort(catalog), ctx, sample_sku="sku-sneakers-42"
    )
    await assert_signer_contract(KeyRing(LocalSigner.generate(kid="contract-k1")))
    await assert_signer_contract(LocalSigner.generate("Ed25519", kid="contract-ed"))
    await assert_idempotency_store_contract(FakeIdempotencyStore())


async def test_ucp_client_discovered_shop_and_profile_fetcher_edges() -> None:
    from ucp.client import UCPClient
    from ucp.jose import ECDSA_ALGORITHMS, jws_sign
    from ucp.testing import FakeOrderPort, create_fake_shop
    from ucp.transports import rest

    k1 = LocalSigner.generate(kid="k1")
    k2 = LocalSigner.generate(kid="k2")
    ks = KeyRing(k1, k2)
    token = await jws_sign(b"{}", signer=ks, allowed_algs=ECDSA_ALGORITHMS)
    assert token.count(".") == 2

    shop = create_fake_shop()
    shop.ports.order = FakeOrderPort(
        owner=RequestContext(caller_profile_url="https://agent.example/.well-known/ucp"),
        orders={
            "ord-1": {
                "ucp": {"version": "2026-08-25"},
                "id": "ord-1",
                "checkout_id": "chk-1",
                "permalink_url": "https://shop.example/orders/ord-1",
                "line_items": [
                    {
                        "id": "li-1",
                        "item": {"id": "sku-sneakers-42", "title": "White / 42", "price": 8900},
                        "quantity": {"total": 1, "fulfilled": 0},
                        "totals": [{"type": "total", "amount": 8900}],
                        "status": "processing",
                    }
                ],
                "fulfillment": {},
                "currency": "USD",
                "totals": [{"type": "total", "amount": 8900}],
            }
        },
    )
    from ucp.server import PipelineConfig, RequestPipeline

    app = rest.create_app(
        shop,
        pipeline=RequestPipeline(shop, config=PipelineConfig.insecure_dev()),
        public_base_url="https://shop.example",
    )

    async with (
        httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as http,
        UCPClient(
            agent_profile_url="https://agent.example/.well-known/ucp",
            http=http,
        ) as client,
    ):
        discovered = await client.discover("https://shop.example")
        assert discovered.supports("dev.ucp.common.payment.ap2_mandate") is False
        await discovered.catalog.search(
            "sneakers", context={"locale": "en"}, filters={"brand": "Scoutelle"}, cursor="c1"
        )
        await discovered.catalog.product(
            "prod-sneakers",
            selected=[{"name": "Size", "value": "42"}],
            preferences=["fit"],
            context={"locale": "en"},
        )
        await discovered.catalog.lookup(
            ["prod-sneakers"], context={"locale": "en"}, filters={"in_stock": True}
        )
        chk = await discovered.checkouts.create(
            line_items=[{"item": {"id": "sku-sneakers-42"}, "quantity": 1}]
        )
        await discovered.checkouts.get(chk.data.id)
        await discovered.checkouts.update(
            chk.data.id, line_items=[{"item": {"id": "sku-sneakers-42"}, "quantity": 2}]
        )
        canceled = await discovered.checkouts.cancel(chk.data.id)
        assert canceled.data.status == "canceled"
        order = await discovered.orders.get("ord-1")
        assert order.data.id == "ord-1"


async def test_profile_fetcher_error_branches() -> None:
    """Checks, in order:

    - Ed25519 key rejected when only ECDSA is allowed.
    - SafeProfileFetcher error branches (no-store, bad json, non-dict json, HTTP error, DNS fail).
    """
    from ucp.jose import ECDSA_ALGORITHMS, JOSEError, jws_sign

    ed_ks = KeyRing(LocalSigner.generate("Ed25519", kid="ed-1"))
    with pytest.raises(JOSEError, match="not allowed"):
        await jws_sign(b"{}", signer=ed_ks, allowed_algs=ECDSA_ALGORITHMS)

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/nostore":
            return httpx2.Response(200, json={"keys": []}, headers={"Cache-Control": "no-store"})
        if request.url.path == "/badjson":
            return httpx2.Response(200, content=b"{bad")
        if request.url.path == "/list":
            return httpx2.Response(200, json=[1, 2, 3])
        raise httpx2.ConnectError("boom", request=request)

    def resolver(host: str, port: int) -> list[str]:
        del port
        if host == "nodns.example":
            raise OSError("nxdomain")
        if host == "empty.example":
            return []
        return ["93.184.216.34"]

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as http:
        fetcher = SafeProfileFetcher(http=http, resolver=resolver)
        assert await fetcher.fetch("https://a.example/nostore") == {"keys": []}
        with pytest.raises(UCPError, match="not valid JSON"):
            await fetcher.fetch("https://a.example/badjson")
        with pytest.raises(UCPError, match="JSON object"):
            await fetcher.fetch("https://a.example/list")
        with pytest.raises(UCPError, match="Failed to fetch"):
            await fetcher.fetch("https://a.example/err")
        with pytest.raises(UCPError, match="Could not resolve"):
            await fetcher.fetch("https://nodns.example/.well-known/ucp")
        with pytest.raises(UCPError, match="no addresses"):
            await fetcher.fetch("https://empty.example/.well-known/ucp")
        await fetcher.aclose()


async def test_commerce_client_circuit_breaker_and_shop_reconcile_edges() -> None:
    """Checks, in order:

    - Shop reconcile when status is not complete_in_progress is a no-op.
    - Handoff on complete_checkout when no payment port & no payment supplied.
    """
    from ucp.client import UCPClient
    from ucp.protocol import AgentProfile, AllowlistHostPolicy
    from ucp.server import Shop
    from ucp.testing import create_fake_shop

    clk = FakeClock(1000.0)
    breaker = CircuitBreaker(failure_threshold=1, recovery_timeout_seconds=10.0, clock=clk)
    policy = AllowlistHostPolicy(["shop.example"])
    agent = AgentProfile(profile_url="https://agent.example/.well-known/ucp")

    def fail_handler(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(503)

    async with (
        httpx2.AsyncClient(transport=httpx2.MockTransport(fail_handler)) as http,
        UCPClient(
            agent_profile_url=agent.profile_url,
            policy=policy,
            agent=agent,
            http=http,
            circuit_breaker=breaker,
        ) as cc,
    ):
        with pytest.raises(UCPError):
            await cc.profile("shop.example")
        with pytest.raises(CircuitOpenError):
            await cc.profile("shop.example")

    shop = create_fake_shop(with_payment=True)
    ctx = RequestContext(caller_profile_url="https://agent.example")
    chk = await shop.handle_operation(
        "create_checkout",
        {"checkout": {"line_items": [{"item": {"id": "sku-sneakers-42"}, "quantity": 1}]}},
        ctx,
    )
    same = await shop.reconcile_checkout(chk["id"], ctx)
    assert same["status"] == "ready_for_complete"

    handoff_shop = create_fake_shop(with_payment=False, handoff_base_url="https://shop.example/pay")
    c2 = await handoff_shop.handle_operation(
        "create_checkout", {"checkout": {"line_items": []}}, ctx
    )
    assert c2["status"] == "requires_escalation"

    shop_no_pay = Shop(
        catalog=FakeCatalogPort(),
        checkout=FakeCheckoutPort(),
        handoff_base_url="https://shop.example/handoff",
    )
    c3 = await shop_no_pay.handle_operation(
        "create_checkout",
        {"checkout": {"line_items": [{"item": {"id": "sku-sneakers-42"}, "quantity": 1}]}},
        ctx,
    )
    esc = await shop_no_pay.handle_operation(
        "complete_checkout", {"id": c3["id"], "checkout": {}}, ctx
    )
    assert esc["status"] == "requires_escalation"


async def test_additional_pipeline_keystore_and_policy_edges() -> None:
    from ucp.jose import JOSEError, jws_header, jws_sign, published_jwks
    from ucp.server import (
        KeyRing,
        PipelineRequest,
        RequestPipeline,
        Shop,
    )
    from ucp.testing import FakeCatalogPort, FakeCheckoutPort

    old, new = LocalSigner.generate(kid="old"), LocalSigner.generate(kid="new")
    ring = KeyRing(new, old)
    assert [k["kid"] for k in published_jwks(ring)] == ["new", "old"]
    assert jws_header(await jws_sign(b"{}", signer=ring))["kid"] == "new"
    with pytest.raises(JOSEError, match="public JWKs"):
        KeyRing(new, {**old.public_jwk(), "d": "x"})

    p = SafeHTTPSHostPolicy()
    with pytest.raises(UCPError, match="HTTPS"):
        p.validate_merchant_host("http://shop.example")
    with pytest.raises(UCPError, match="Invalid merchant host"):
        p.validate_merchant_host("shop.example/bad")
    with pytest.raises(UCPError, match="clean HTTPS URL"):
        p.validate_service_endpoint("http://shop.example/mcp", merchant_host="shop.example")

    shop = Shop(
        catalog=FakeCatalogPort(),
        checkout=FakeCheckoutPort(),
        keys=KeyRing(LocalSigner.generate(kid="s1")),
    )
    from ucp.server import PipelineConfig

    pipe = RequestPipeline(shop, config=PipelineConfig.insecure_dev())
    res = await pipe.handle(
        PipelineRequest(
            operation="search_catalog",
            method="POST",
            url="https://shop.example/mcp",
            headers={},
            raw_body=b"{}",
            payload={"meta": {"ucp-agent": {"profile": "https://agent.example"}}},
        )
    )
    assert res.status_code == 200
