import asyncio
from dataclasses import replace
from typing import Any

import httpx2
import pytest

from ucp.client import CircuitBreaker, SafeProfileFetcher, UCPClient, make_guarded_client
from ucp.core import (
    ConflictError,
    FakeClock,
    RequestContext,
    SignatureError,
    StoreUnavailableError,
    UCPError,
)
from ucp.jose import LocalSigner
from ucp.protocol.policy import SafeHTTPSHostPolicy, is_forbidden_ip
from ucp.protocol.signatures import sign_request, verify_request
from ucp.server import (
    KeyRing,
    OutboxEvent,
    PipelineConfig,
    PipelineRequest,
    RequestPipeline,
    Shop,
    dispatch_outbox,
    extract_agent_profile_url,
)
from ucp.testing import (
    FakeAgentIdentity,
    FakeCheckoutPort,
    FakeOrderPort,
    FakePaymentPort,
    StaticProfileFetcher,
    create_fake_shop,
    fake_payment,
)
from ucp.testing.stores import FakeIdempotencyStore, FakeOutboxStore
from ucp.transports import MCPTransport, RESTTransport, rest
from ucp.transports._asgi import decode_asgi_headers, parse_json_body
from ucp.transports._http_common import _retry_after

BASE = "https://shop.example"
CTX = RequestContext("https://agent.example")
LINES = [{"item": {"id": "sku-sneakers-42"}, "quantity": 1}]
CREATE = {"checkout": {"line_items": LINES}}


async def test_shared_repository_compare_and_swap():
    barrier = asyncio.Barrier(2)

    class Race(FakeCheckoutPort):
        async def save(self, record, *, expected_version):
            if record.snapshot["status"] == "complete_in_progress":
                await barrier.wait()
            await super().save(record, expected_version=expected_version)

    port = Race()
    provider = FakePaymentPort()
    workers = [Shop(checkout=port, payment=provider) for _ in range(2)]
    created = await workers[0].handle_operation("create_checkout", CREATE, CTX)
    cid = created["id"]
    results = await asyncio.gather(
        *(
            w.handle_operation(
                "complete_checkout", {"id": cid, "checkout": {"payment": fake_payment()}}, CTX
            )
            for w in workers
        ),
        return_exceptions=True,
    )
    assert sum(isinstance(r, ConflictError) for r in results) == 1
    assert len(provider._records) == 1
    assert (await port.load(cid, CTX)).snapshot["status"] == "completed"


async def test_order_recovery_and_scoped_cart():
    shop = create_fake_shop()
    cart = await shop.handle_operation("create_cart", {"cart": {"line_items": LINES}}, CTX)
    for op in ("update_cart", "get_cart", "cancel_cart"):
        with pytest.raises(UCPError):
            await shop.handle_operation(op, {"id": cart["id"]}, replace(CTX, tenant_id="other"))
    assert await shop.handle_operation("update_cart", {"id": cart["id"]}, CTX) == cart
    await shop.handle_operation("cancel_cart", {"id": cart["id"]}, CTX)
    with pytest.raises(ConflictError):
        await shop.handle_operation("update_cart", {"id": cart["id"]}, CTX)
    with pytest.raises(ValueError):
        FakeOrderPort({"bad": {}})

    class Offline(FakeOrderPort):
        async def put(self, order, ctx):
            raise StoreUnavailableError()

    shop.ports.order = Offline()
    chk = await shop.handle_operation("create_checkout", CREATE, CTX)
    with pytest.raises(StoreUnavailableError):
        await shop.handle_operation(
            "complete_checkout", {"id": chk["id"], "checkout": {"payment": fake_payment()}}, CTX
        )
    shop.ports.order = FakeOrderPort()
    completed = await shop.reconcile_checkout(chk["id"])
    assert (await shop.ports.order.get(completed["order"]["id"], CTX))["checkout_id"] == chk["id"]


async def test_leases_and_audit_failure():
    clock = FakeClock()
    store = FakeIdempotencyStore(clock=clock)
    kwargs: dict[str, Any] = dict(caller="a", operation="create_checkout", key="k")

    async def reserve(lease):
        return await store.reserve(
            **kwargs, body_hash=b"x", expires_at=clock.utc_now().timestamp() + 300, lease=lease
        )

    assert await reserve("old") is None
    clock.advance(121)
    assert await reserve("current") is None
    await store.release(**kwargs, lease="old")
    with pytest.raises(StoreUnavailableError):
        await store.complete(**kwargs, response={}, lease="old")
    assert (await reserve("other")).lease == "current"

    class BrokenAudit:
        async def record(self, entry):
            raise RuntimeError("audit unavailable")

    pipe = RequestPipeline(
        create_fake_shop(),
        config=PipelineConfig.insecure_dev(),
        audit=BrokenAudit(),
        idempotency=FakeIdempotencyStore(),
    )
    request = PipelineRequest(
        "create_checkout",
        "POST",
        BASE,
        {"ucp-agent": 'profile="https://agent.example"'},
        b"{}",
        CREATE,
        "key",
    )
    with pytest.raises(UCPError) as error:
        await pipe.handle(replace(request, payload={"checkout": {"status": "completed"}}))
    assert error.value.code == 400
    response = await pipe.handle(request)
    response.body.clear()
    replay = await pipe.handle(request)
    assert replay.replayed and replay.body["id"]
    with pytest.raises(UCPError) as error:
        await pipe.handle(replace(request, payload={"large": 2**60}))
    assert error.value.code == 400


async def test_asgi_boundaries_and_protocol():
    app = rest.create_app(create_fake_shop(), mcp_path="/mcp")
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=BASE) as http:
        assert (await http.get("https://other.example/.well-known/ucp")).status_code == 400
        assert (await http.head("/.well-known/ucp")).headers["cache-control"].startswith("public")
        assert (await http.post("/.well-known/ucp")).status_code == 405
        assert (await http.get("/mcp")).status_code == 405
        assert (await http.get("/ucp/carts")).status_code == 405
        assert (await http.get("/carts/1")).status_code == 404
        assert (await http.post("/ucp/carts", json={})).headers["cache-control"] == "no-store"
        assert (
            await http.post(
                "/ucp/carts", headers={"ucp-agent": 'profile="https://agent.example"'}, json={}
            )
        ).status_code == 401
        for method in ["initialize", "tools/list"]:
            params = (
                {
                    "protocolVersion": "2025-06-18",
                    "clientInfo": {"name": "test", "version": "1"},
                    "capabilities": {},
                }
                if method == "initialize"
                else {}
            )
            rpc = await http.post(
                "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
            )
            assert rpc.json()["result"]
        assert (
            await http.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        ).status_code == 202
        invalid = await http.post("/mcp", json={})
        assert invalid.status_code == 400 and invalid.json()["error"]["code"] == -32602
        for name in ["bad", "create_cart"]:
            rpc = await http.post(
                "/mcp",
                headers={"idempotency-key": "a"},
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": name, "arguments": {"meta": {"idempotency-key": "b"}}},
                },
            )
            assert rpc.json()["error"]["code"] == -32602
    events = iter(["lifespan.startup", "lifespan.shutdown"])
    sent = []

    async def receive():
        return {"type": next(events)}

    async def send(message):
        sent.append(message)

    await app({"type": "lifespan"}, receive, send)
    await app({"type": "websocket", "path": "/"}, receive, send)
    assert [m["type"] for m in sent] == [
        "lifespan.startup.complete",
        "lifespan.shutdown.complete",
        "websocket.close",
    ]


async def test_strict_inputs_and_signature_coverage():
    for body in (b'{"x":1,"x":2}', b'{"x":NaN}', b"[1]", b"[" * 2000 + b"]" * 2000, b'{"x":1e999}'):
        with pytest.raises(UCPError):
            parse_json_body(body)
    with pytest.raises(UCPError):
        decode_asgi_headers({"headers": [(b"Host", b"a"), (b"host", b"b")]})
    assert parse_json_body(b"") == {}
    for value in ["garbage", "profile=42", 'profile="https://other.example"']:
        with pytest.raises(UCPError):
            extract_agent_profile_url(
                {"UCP-Agent": value}, {"meta": {"ucp-agent": {"profile": "https://agent.example"}}}
            )
    key = LocalSigner.generate(kid="sig")
    url = BASE + "/test?x=1"
    headers = {"Idempotency-Key": "abc"}
    for components, created, reason in [
        (None, 1, "signature_stale"),
        (["@method", "@authority", "@path"], 500, "coverage_insufficient"),
    ]:
        signed = await sign_request(
            method="GET",
            url=url,
            signer=key,
            body=None,
            headers=headers,
            components=components,
            created=created,
        )
        with pytest.raises(SignatureError) as err:
            verify_request(
                method="GET",
                url=url,
                headers=headers | signed,
                body=None,
                keys=[key.public_jwk()],
                now=500,
            )
        assert err.value.reason == reason
    for host in [
        "127.1",
        "0x7f.1",
        "2130706433",
        "shop.example:80",
        "https://x.example:bad",
        "https://user@evil.example",
    ]:
        with pytest.raises(UCPError):
            SafeHTTPSHostPolicy().validate_merchant_host(host)
    for ip in ["64:ff9b::7f00:1", "2002:7f00:1::", "fe80::1%2"]:
        assert is_forbidden_ip(ip)
    assert _retry_after(httpx2.Response(429, headers={"Retry-After": "99999"})) == 10


async def test_real_guard_and_bounded_streams():
    fetcher = SafeProfileFetcher(resolver=lambda *_: ["10.1.2.3"])
    try:
        with pytest.raises(UCPError, match="forbidden"):
            await fetcher.fetch(BASE)
    finally:
        await fetcher.aclose()
    async with make_guarded_client(resolver=lambda *_: ["::1"]) as http:
        for transport in (RESTTransport(http), MCPTransport(http)):
            with pytest.raises(UCPError, match="forbidden"):
                await transport.invoke(
                    endpoint=BASE,
                    operation="search_catalog",
                    payload={},
                    agent_profile_url=CTX.caller_profile_url,
                )
    async with httpx2.AsyncClient() as plain:
        with pytest.raises(UCPError, match="guarded"):
            await UCPClient(agent_profile_url=CTX.caller_profile_url, http=plain).discover(BASE)
    async with httpx2.AsyncClient(
        transport=httpx2.MockTransport(lambda _: httpx2.Response(200, content=b"x" * 1048577))
    ) as http:
        client = UCPClient(agent_profile_url=CTX.caller_profile_url, http=http)
        with pytest.raises(UCPError, match="byte limit"):
            await client.discover(BASE)
        with pytest.raises(UCPError, match="byte limit"):
            await RESTTransport(http).invoke(
                endpoint=BASE,
                operation="search_catalog",
                payload={},
                agent_profile_url=CTX.caller_profile_url,
            )
        await client.aclose()
    outbox = FakeOutboxStore()
    await outbox.enqueue(OutboxEvent("bad", "https://127.0.0.1", {}, 1))
    assert (
        await dispatch_outbox(outbox, signer=KeyRing(LocalSigner.generate(kid="x")), max_attempts=1)
        == 0
    )
    assert not await outbox.pending()


async def test_encoded_order_id_is_signed_and_routed_once():
    agent = FakeAgentIdentity.create()
    shop = create_fake_shop()
    oid = "abc xyz %2F"
    shop.ports.order = FakeOrderPort(
        {oid: {"id": oid, "checkout_id": "c1"}}, owner=RequestContext(agent.profile_url)
    )
    profiles = StaticProfileFetcher()
    profiles.register(agent.profile_url, agent.profile_document())
    app = rest.create_app(shop, pipeline=RequestPipeline(shop, profile_fetcher=profiles))
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as http:
        client = UCPClient(agent_profile_url=agent.profile_url, http=http, signer=agent.key)
        assert (await (await client.connect("shop.example")).call_tool("get_order", {"id": oid}))[
            "id"
        ] == oid
        with pytest.raises(UCPError) as error:
            await (await client.connect("shop.example")).orders.get("unknown")
        assert error.value.messages and error.value.http_status == 404
        other = UCPClient(
            agent_profile_url=agent.profile_url,
            http=http,
            signer=LocalSigner.generate(kid=agent.key.kid),
        )
        with pytest.raises(UCPError) as error:
            await (await other.connect("shop.example")).orders.get(oid)
        assert error.value.http_status == 401
        for unsafe in ("../checkout-sessions/c1/cancel", "a/b", "..", "a\\b", "a\x00b"):
            with pytest.raises(UCPError, match="safe 'id'"):
                await (await client.connect("shop.example")).orders.get(unsafe)


async def test_breaker_timeout_and_cancellation():
    shop = create_fake_shop()
    profile = await shop.profile_document(rest_endpoint=BASE + "/ucp")
    clock = FakeClock()
    breaker = CircuitBreaker(failure_threshold=1, recovery_timeout_seconds=1, clock=clock)
    started = asyncio.Event()
    mode = "timeout"

    async def handler(request):
        if request.url.path == "/.well-known/ucp":
            return httpx2.Response(200, json=profile)
        if mode == "timeout":
            raise TimeoutError
        if mode == "cancel":
            started.set()
            await asyncio.Event().wait()
        return httpx2.Response(200, json={"products": []})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as http:
        client = UCPClient(
            agent_profile_url=CTX.caller_profile_url, http=http, circuit_breaker=breaker
        )
        merchant = await client.discover(BASE)
        with pytest.raises(UCPError):
            await merchant.catalog.search("a")
        assert breaker.is_open(merchant.host)
        clock.advance(2)
        mode = "cancel"
        task = asyncio.create_task(merchant.catalog.search("a"))
        await asyncio.wait_for(started.wait(), 1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        mode = "ok"
        assert not (await merchant.catalog.search("a")).data


async def test_pipeline_storage_and_internal_errors_are_redacted():
    from ucp.core.errors import IllegalTransitionError

    class BrokenStore(FakeIdempotencyStore):
        async def reserve(self, **kw):
            raise RuntimeError("secret")

    class BrokenCompletion(FakeIdempotencyStore):
        async def complete(self, **kw):
            raise RuntimeError("secret")

    request = PipelineRequest(
        "create_checkout",
        "POST",
        BASE,
        {"ucp-agent": 'profile="https://agent.example"'},
        b"{}",
        CREATE,
        "k",
    )
    for store in [BrokenStore(), BrokenCompletion()]:
        pipe = RequestPipeline(
            create_fake_shop(), config=PipelineConfig.insecure_dev(), idempotency=store
        )
        with pytest.raises(StoreUnavailableError) as err:
            await pipe.handle(request)
        assert "secret" not in str(err.value)

    class BrokenShop(Shop):
        async def handle_operation(self, operation, payload, ctx):
            raise _failure

    pipe = RequestPipeline(BrokenShop(), config=PipelineConfig.insecure_dev())
    for _failure, code in [(IllegalTransitionError("secret"), 409), (ValueError("secret"), 500)]:
        with pytest.raises(UCPError) as err:
            await pipe.handle(request)
        assert err.value.code == code and "secret" not in str(err.value)


async def test_bad_webhook_cannot_block_later_orders():
    box = FakeOutboxStore()
    for name in ["bad", "good"]:
        await box.enqueue(OutboxEvent(name, BASE + "/" + name, {}, 1))
    async with httpx2.AsyncClient(
        transport=httpx2.MockTransport(
            lambda r: httpx2.Response(502 if r.url.path == "/bad" else 204)
        )
    ) as http:
        assert (
            await dispatch_outbox(
                box, http=http, signer=KeyRing(LocalSigner.generate(kid="a")), max_retries=0
            )
            == 1
        )
    pending = await box.pending()
    assert len(pending) == 1 and pending[0].event_id == "bad" and pending[0].attempts == 1


async def test_plain_requests_cannot_modify_protected_fields():
    shop = create_fake_shop()
    for line, message in [
        ({"item": {"id": "sku-sneakers-42", "price": 1}, "quantity": 1}, "server-owned"),
        ({"item": {"id": "sku-sneakers-42", "title": "x"}, "quantity": 1}, "server-owned"),
        ({"item": {"id": "sku-sneakers-42"}, "quantity": 1, "totals": []}, "server-owned"),
        ({"sku_id": "sku-sneakers-42", "quantity": 1}, "Invalid 'line_items'"),
        ({"item": {"id": "sku-sneakers-42"}, "quantity": True}, "Invalid 'line_items'"),
        ({"item": {"id": "sku-sneakers-42"}}, "Invalid 'line_items'"),
    ]:
        with pytest.raises(UCPError, match=message):
            await shop.handle_operation(
                "create_checkout", {"checkout": {"line_items": [line]}}, CTX
            )
    no_payment = create_fake_shop(with_payment=False, handoff_base_url=BASE + "/handoff")
    handoff = await no_payment.handle_operation("create_checkout", CREATE, CTX)
    assert handoff == await no_payment.handle_operation("get_checkout", {"id": handoff["id"]}, CTX)
    assert handoff == await no_payment.handle_operation(
        "complete_checkout",
        {"id": handoff["id"], "checkout": {"payment": fake_payment("skip")}},
        CTX,
    )


async def test_guarded_cache_and_error_handling():
    from ucp.client.profile_fetcher import read_limited
    from ucp.transports._http_common import _send_with_retry

    count = 0

    async def profile(request):
        nonlocal count
        count += 1
        await asyncio.sleep(0)
        return httpx2.Response(200, json={"keys": [{"kid": "one"}]})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(profile)) as http:
        fetcher = SafeProfileFetcher(http=http, resolver=lambda *_: ["8.8.8.8"])
        docs = await asyncio.gather(*(fetcher.fetch(BASE) for _ in range(5)))
        docs[0]["keys"].clear()
        assert count == 1 and docs[1]["keys"] and (await fetcher.fetch(BASE))["keys"]

    async def fails():
        raise httpx2.ConnectError("internal")

    with pytest.raises(UCPError) as exc:
        await _send_with_retry(fails, max_retries=0, backoff_base=0, sleep=asyncio.sleep)
    assert exc.value.code == 502 and "internal" not in str(exc.value)
    with pytest.raises(UCPError, match="Compressed"):
        await read_limited(httpx2.Response(200, headers={"Content-Encoding": "custom"}), 5)

    async def disconnect():
        return {"type": "http.disconnect"}

    sent = []

    async def send(message):
        sent.append(message)

    await rest.create_app(create_fake_shop())(
        {
            "type": "http",
            "method": "POST",
            "path": "/ucp/carts",
            "headers": [(b"host", b"shop.example")],
        },
        disconnect,
        send,
    )
    assert sent[0]["status"] == 400 and b"disconnected" in sent[1]["body"]


async def test_rate_limit_and_asgi_malformed_requests():
    from ucp.server import SlidingWindowRateLimiter

    shop = create_fake_shop()
    app = rest.create_app(
        shop,
        pipeline=RequestPipeline(
            shop,
            config=PipelineConfig.insecure_dev(),
            rate_limiter=SlidingWindowRateLimiter(max_requests=1),
        ),
    )
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app),
        base_url=BASE,
        headers={"UCP-Agent": 'profile="https://agent.example"'},
    ) as http:
        assert (await http.get("/ucp/orders/%FF")).status_code == 400
        assert (await http.post("/ucp/catalog/search", json={})).status_code == 200
        limited = await http.post("/ucp/catalog/search", json={})
        assert limited.status_code == 429 and int(limited.headers["Retry-After"]) > 0
    limiter = SlidingWindowRateLimiter(clock=FakeClock())
    for n in range(4096):
        assert await limiter.allow(str(n))
    assert await limiter.allow("overflow")


async def test_retry_identical_payload_after_transient_port_error():
    class TransientPrice(FakeCheckoutPort):
        calls = 0

        async def price(self, data, ctx, previous=None):
            self.calls += 1
            if self.calls == 1:
                raise StoreUnavailableError()
            return await super().price(data, ctx, previous)

    port = TransientPrice()
    pipe = RequestPipeline(
        Shop(checkout=port),
        config=PipelineConfig.insecure_dev(),
        idempotency=FakeIdempotencyStore(),
    )
    request = PipelineRequest(
        "create_checkout",
        "POST",
        BASE,
        {"ucp-agent": 'profile="https://agent.example"'},
        b"{}",
        CREATE,
        "stable",
    )
    with pytest.raises(StoreUnavailableError):
        await pipe.handle(request)
    success = await pipe.handle(request)
    replay = await pipe.handle(request)
    assert not success.replayed and replay.replayed
    assert success.body == replay.body and port.calls == 2


@pytest.mark.parametrize("mode", ["legacy", "auto"])
async def test_official_mcp_client_signed_replay(mode):
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client

    from ucp.protocol.signatures import agent_header

    shop = create_fake_shop()
    agent = FakeAgentIdentity.create()
    pipe = RequestPipeline(
        shop,
        profile_fetcher=StaticProfileFetcher({agent.profile_url: agent.profile_document()}),
        idempotency=FakeIdempotencyStore(),
    )
    app = rest.create_app(shop, pipeline=pipe, mcp_path="/tools")
    responses = []

    async def sign(request: httpx2.Request):
        request.headers["UCP-Agent"] = agent_header(agent.profile_url)
        request.headers["Idempotency-Key"] = "create-once"
        request.headers.update(
            await sign_request(
                method=request.method,
                url=request.url,
                headers=request.headers,
                body=await request.aread(),
                signer=agent.key,
            )
        )

    async def capture(response: httpx2.Response):
        responses.append(response.headers)

    async with (
        httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app),
            event_hooks={"request": [sign], "response": [capture]},
        ) as http,
        Client(streamable_http_client(BASE + "/tools", http_client=http), mode=mode) as client,
    ):
        tools = await client.list_tools()
        assert any(
            tool.name == "create_cart" and "cart" in tool.input_schema["properties"]
            for tool in tools.tools
        )
        args = {
            "cart": {"line_items": LINES},
            "meta": {"ucp-agent": {"profile": agent.profile_url}, "idempotency-key": "create-once"},
        }
        first = await client.call_tool("create_cart", args)
        second = await client.call_tool("create_cart", args)
        assert not first.is_error and first.structured_content["id"]
        assert second.structured_content == first.structured_content
        assert responses[-1]["x-idempotency-replayed"] == "true"
        assert responses[-1]["cache-control"] == "no-store"


async def test_mcp_redirect_is_never_followed():
    seen = []

    def redirect(request: httpx2.Request):
        seen.append(request.url.path)
        return httpx2.Response(307, headers={"Location": BASE + "/elsewhere"})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(redirect)) as http:
        with pytest.raises(UCPError, match="redirect"):
            await MCPTransport(http).invoke(
                endpoint=BASE + "/mcp",
                agent_profile_url=CTX.caller_profile_url,
                operation="search_catalog",
                payload={},
            )
    assert seen and set(seen) == {"/mcp"}


@pytest.mark.parametrize("value", [True, 1.0, "1"])
async def test_wire_models_reject_coerced_amounts(value):
    from copy import deepcopy

    from ucp.protocol import parse_cart, parse_catalog_item, parse_checkout, parse_order
    from ucp.testing.fake_shop import DEFAULT_DEMO_PRODUCTS

    shop = create_fake_shop()
    cart = await shop.handle_operation("create_cart", {"cart": {"line_items": LINES}}, CTX)
    checkout = await shop.handle_operation("create_checkout", CREATE, CTX)
    completed = await shop.handle_operation(
        "complete_checkout", {"id": checkout["id"], "checkout": {"payment": fake_payment()}}, CTX
    )
    order = await shop.handle_operation("get_order", {"id": completed["order"]["id"]}, CTX)
    for parse, snapshot in [(parse_cart, cart), (parse_checkout, checkout), (parse_order, order)]:
        snapshot["totals"][-1]["amount"] = value
        with pytest.raises(ValueError):
            parse(snapshot, merchant_host="shop.example")
        snapshot["totals"][-1]["amount"] = 8900
        snapshot["line_items"][0]["item"]["price"] = value
        with pytest.raises(ValueError):
            parse(snapshot, merchant_host="shop.example")
    product = deepcopy(DEFAULT_DEMO_PRODUCTS[0])
    product["variants"][0]["price"]["amount"] = value
    assert parse_catalog_item(product, merchant_host="shop.example") is None


async def test_checkout_expiration_blocks_new_attempts_but_allows_reconciliation():
    clock = FakeClock()
    port = FakeCheckoutPort()
    provider = FakePaymentPort(mode="timeout")
    shop = Shop(checkout=port, payment=provider, clock=clock)
    for expires in [
        clock.utc_now().isoformat(),
        "bad",
        clock.utc_now().replace(tzinfo=None).isoformat(),
    ]:
        cid = (await shop.handle_operation("create_checkout", CREATE, CTX))["id"]
        port._sessions[cid].snapshot["expires_at"] = expires
        with pytest.raises(ConflictError) as err:
            await shop.handle_operation(
                "complete_checkout", {"id": cid, "checkout": {"payment": fake_payment()}}, CTX
            )
        assert err.value.reason == "checkout_expired"
        assert port._sessions[cid].payment_key is None
    assert not provider._records
    from datetime import timedelta

    port._sessions[cid].snapshot["expires_at"] = (
        clock.utc_now() + timedelta(seconds=1)
    ).isoformat()
    pending = await shop.handle_operation(
        "complete_checkout", {"id": cid, "checkout": {"payment": fake_payment()}}, CTX
    )
    assert pending["status"] == "complete_in_progress"
    clock.advance(1)
    assert (await shop.reconcile_checkout(cid))["status"] == "completed"
    assert len(provider._records) == 1


async def test_checkout_cannot_lose_currency_or_change_total_shape_before_payment():
    port = FakeCheckoutPort()
    provider = FakePaymentPort(mode="timeout")
    shop = Shop(checkout=port, payment=provider)
    cid = (await shop.handle_operation("create_checkout", CREATE, CTX))["id"]
    snapshot = port._sessions[cid].snapshot
    for change in [
        {"currency": None},
        {"currency": "ZZZ"},
        {"totals": [{"type": "total", "amount": {"amount": 8900}}]},
        {"totals": snapshot["totals"] * 2},
    ]:
        original = snapshot.copy()
        snapshot.update(change)
        with pytest.raises(ConflictError) as err:
            await shop.handle_operation(
                "complete_checkout", {"id": cid, "checkout": {"payment": fake_payment()}}, CTX
            )
        assert err.value.reason == "price_changed"
        snapshot.update(original)
    assert not provider._records
    await shop.handle_operation(
        "complete_checkout", {"id": cid, "checkout": {"payment": fake_payment()}}, CTX
    )
    port._sessions[cid] = replace(port._sessions[cid], approved_total=None)
    with pytest.raises(ConflictError):
        await shop.reconcile_checkout(cid)
