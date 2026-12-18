from datetime import UTC, datetime

import httpx2
import pytest

from ucp.client import UCPClient
from ucp.core import (
    AuthorizationError,
    ConflictError,
    FakeClock,
    PayloadTooLargeError,
    RateLimitError,
    RequestContext,
    SignatureError,
    StoreUnavailableError,
    UCPError,
)
from ucp.jose import LocalSigner, published_jwks
from ucp.protocol import verify_order_webhook
from ucp.server import (
    KeyRing,
    PipelineConfig,
    PipelineRequest,
    RequestPipeline,
    Shop,
    SlidingWindowRateLimiter,
    dispatch_outbox,
)
from ucp.testing import (
    FakeAgentIdentity,
    FakeCatalogPort,
    FakeCheckoutPort,
    FakeOrderPort,
    FakePaymentPort,
    StaticProfileFetcher,
    create_fake_shop,
    fake_payment,
)
from ucp.testing.stores import FakeAuditStore, FakeIdempotencyStore, FakeOutboxStore
from ucp.transports import mcp, rest


async def test_end_to_end_mcp_and_rest_server_with_ucp_client() -> None:
    shop = create_fake_shop(with_payment=True)
    agent = FakeAgentIdentity.create()
    pipeline = RequestPipeline(
        shop,
        profile_fetcher=StaticProfileFetcher({agent.profile_url: agent.profile_document()}),
        idempotency=FakeIdempotencyStore(),
    )
    mcp_app = mcp.create_app(shop, pipeline=pipeline, public_base_url="https://shop.example")
    rest_app = rest.create_app(shop, pipeline=pipeline, public_base_url="https://shop.example")

    for app, expected_transport in ((mcp_app, "mcp"), (rest_app, "rest")):
        async with (
            httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as http,
            UCPClient(
                agent_profile_url=agent.profile_url,
                signer=agent.key,
                allowed_hosts=["shop.example"],
                http=http,
            ) as client,
        ):
            discovered = await client.discover("https://shop.example")
            assert discovered.profile.binding_for(expected_transport) is not None
            assert discovered.supports("dev.ucp.shopping.catalog")

            items = await discovered.catalog.search("sneakers")
            assert len(items.data) == 1
            sku = items.data[0].variants[0].sku_id

            product = await discovered.catalog.product(items.data[0].item_id)
            assert product.data is not None
            batch = await discovered.catalog.lookup([items.data[0].item_id])
            assert len(batch.data) == 1

            cart = await discovered.carts.create(line_items=[{"item": {"id": sku}, "quantity": 1}])
            await discovered.carts.get(cart.data.id)
            await discovered.carts.update(
                cart.data.id, line_items=[{"item": {"id": sku}, "quantity": 2}]
            )
            await discovered.carts.cancel(cart.data.id)

            chk = await discovered.checkouts.create(
                line_items=[{"item": {"id": sku}, "quantity": 1}],
                idempotency_key=f"chk-{expected_transport}",
            )
            assert chk.data.status == "ready_for_complete"
            completed = await discovered.checkouts.complete(
                chk.data.id,
                payment=fake_payment("tok"),
                idempotency_key=f"done-{expected_transport}",
            )
            assert completed.data.status == "completed"


async def test_pipeline_limits_auth_idempotency_audit_and_kill_switch() -> None:
    """Checks, in order:

    - Replay exact same key + body returns stored response.
    - Same key, different body -> 409 Conflict.
    - Kill switch disables complete_checkout without taking catalog offline.
    - Direct pipeline security checks: body limit, missing identity, bad signature, fail-closed
      store, rate limit.
    - Fail-closed idempotency store unavailability.
    - Rate limit exceeded on a tight limiter.
    - Missing idempotency key when required -> 400.
    - In-progress idempotency conflict -> 409.
    - Missing caller signing keys when signature required -> SignatureError.
    - Missing id on get_checkout -> 400.
    """
    agent = FakeAgentIdentity.create()
    fetcher = StaticProfileFetcher({agent.profile_url: agent.profile_document()})
    clk = FakeClock(datetime.now(UTC).timestamp())
    idem = FakeIdempotencyStore(clock=clk)
    audit = FakeAuditStore()
    limiter = SlidingWindowRateLimiter(max_requests=20, window_seconds=60.0, clock=clk)
    shop = create_fake_shop()
    pipe = RequestPipeline(
        shop,
        config=PipelineConfig(
            max_body_bytes=512, require_signature=True, require_idempotency_key=True
        ),
        idempotency=idem,
        audit=audit,
        profile_fetcher=fetcher,
        rate_limiter=limiter,
        clock=clk,
    )
    app = rest.create_app(shop, pipeline=pipe, public_base_url="https://shop.example")

    async with (
        httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as http,
        UCPClient(
            agent_profile_url=agent.profile_url,
            allowed_hosts=["shop.example"],
            http=http,
            signer=agent.key,
        ) as client,
    ):
        discovered = await client.discover("shop.example")
        c1 = await discovered.checkouts.create(
            line_items=[{"item": {"id": "sku-sneakers-42"}, "quantity": 1}],
            idempotency_key="idem-1",
        )
        c2 = await discovered.checkouts.create(
            line_items=[{"item": {"id": "sku-sneakers-42"}, "quantity": 1}],
            idempotency_key="idem-1",
        )
        assert c1.data.id == c2.data.id

        with pytest.raises(UCPError) as exc_info:
            await discovered.checkouts.create(
                line_items=[{"item": {"id": "sku-sneakers-42"}, "quantity": 2}],
                idempotency_key="idem-1",
            )
        assert exc_info.value.code == 409

        shop.complete_checkout_enabled = False
        with pytest.raises(UCPError) as exc_info:
            await discovered.checkouts.complete(
                c1.data.id, payment=fake_payment("t"), idempotency_key="k2"
            )
        assert exc_info.value.code == 503
        assert len((await discovered.catalog.search("sneakers")).data) == 1

    assert len(audit.entries) >= 4

    with pytest.raises(PayloadTooLargeError):
        await pipe.handle(
            PipelineRequest(
                operation="search_catalog",
                method="POST",
                url="https://shop.example/ucp/catalog/search",
                headers={"UCP-Agent": f'profile="{agent.profile_url}"'},
                raw_body=b"x" * 1000,
                payload={},
            )
        )
    with pytest.raises(UCPError, match="UCP-Agent"):
        await pipe.handle(
            PipelineRequest(
                operation="search_catalog",
                method="POST",
                url="https://shop.example/ucp/catalog/search",
                headers={},
                raw_body=b"{}",
                payload={},
            )
        )
    with pytest.raises(SignatureError):
        await pipe.handle(
            PipelineRequest(
                operation="search_catalog",
                method="POST",
                url="https://shop.example/ucp/catalog/search",
                headers={"UCP-Agent": f'profile="{agent.profile_url}"'},
                raw_body=b"{}",
                payload={},
            )
        )

    idem.fail_closed_test = True
    no_sig_pipe = RequestPipeline(
        shop, config=PipelineConfig(require_signature=False), idempotency=idem
    )
    with pytest.raises(StoreUnavailableError):
        await no_sig_pipe.handle(
            PipelineRequest(
                operation="create_checkout",
                method="POST",
                url="https://shop.example/ucp/checkout-sessions",
                headers={"UCP-Agent": f'profile="{agent.profile_url}"'},
                raw_body=b"{}",
                payload={"checkout": {"line_items": []}},
                idempotency_key="k-down",
            )
        )

    tight_limiter = SlidingWindowRateLimiter(max_requests=1, window_seconds=60.0, clock=clk)
    rate_pipe = RequestPipeline(
        shop, config=PipelineConfig(require_signature=False), rate_limiter=tight_limiter, clock=clk
    )
    await rate_pipe.handle(
        PipelineRequest(
            operation="search_catalog",
            method="POST",
            url="https://shop.example/ucp/catalog/search",
            headers={"UCP-Agent": f'profile="{agent.profile_url}"'},
            raw_body=b"{}",
            payload={},
        )
    )
    with pytest.raises(RateLimitError):
        await rate_pipe.handle(
            PipelineRequest(
                operation="search_catalog",
                method="POST",
                url="https://shop.example/ucp/catalog/search",
                headers={"UCP-Agent": f'profile="{agent.profile_url}"'},
                raw_body=b"{}",
                payload={},
            )
        )
    clk.advance(61.0)
    assert await tight_limiter.allow(agent.profile_url) is True

    idem_req_pipe = RequestPipeline(
        shop,
        config=PipelineConfig(require_signature=False, require_idempotency_key=True),
        idempotency=FakeIdempotencyStore(clock=clk),
    )
    with pytest.raises(UCPError, match="Idempotency-Key"):
        await idem_req_pipe.handle(
            PipelineRequest(
                operation="create_checkout",
                method="POST",
                url="https://shop.example/ucp/checkout-sessions",
                headers={"UCP-Agent": f'profile="{agent.profile_url}"'},
                raw_body=b"{}",
                payload={},
            )
        )

    shared_idem = FakeIdempotencyStore(clock=clk)
    from ucp.core import sha256_bytes

    await shared_idem.reserve(
        caller=f'["default","{agent.profile_url}"]',
        operation="create_checkout",
        key="in-prog-1",
        body_hash=sha256_bytes(b'{"checkout":{"line_items":[]}}'),
        expires_at=clk.utc_now().timestamp() + 60.0,
    )
    prog_pipe = RequestPipeline(
        shop, config=PipelineConfig(require_signature=False), idempotency=shared_idem, clock=clk
    )
    with pytest.raises(ConflictError, match="still in progress"):
        await prog_pipe.handle(
            PipelineRequest(
                operation="create_checkout",
                method="POST",
                url="https://shop.example/ucp/checkout-sessions",
                headers={"UCP-Agent": f'profile="{agent.profile_url}"'},
                raw_body=b"{}",
                payload={"checkout": {"line_items": []}},
                idempotency_key="in-prog-1",
            )
        )

    no_keys_fetcher = StaticProfileFetcher({agent.profile_url: {"keys": []}})
    sig_pipe = RequestPipeline(
        shop, config=PipelineConfig(require_signature=True), profile_fetcher=no_keys_fetcher
    )
    with pytest.raises(SignatureError, match="Missing signature"):
        await sig_pipe.handle(
            PipelineRequest(
                operation="search_catalog",
                method="POST",
                url="https://shop.example/ucp/catalog/search",
                headers={"UCP-Agent": f'profile="{agent.profile_url}"'},
                raw_body=b"{}",
                payload={},
            )
        )

    with pytest.raises(UCPError, match="requires 'id'"):
        await no_sig_pipe.handle(
            PipelineRequest(
                operation="get_checkout",
                method="GET",
                url="https://shop.example/ucp/checkout-sessions/",
                headers={"UCP-Agent": f'profile="{agent.profile_url}"'},
                raw_body=b"",
                payload={},
            )
        )


async def test_shop_ownership_price_drift_handoff_and_reconciliation() -> None:
    """Checks, in order:

    - Only catalog and checkout capabilities should be advertised (not cart/order).
    - Cross-tenant / cross-caller access rejected.
    - Price drift after approval rejected.
    - Restore price; payment times out -> stays complete_in_progress, blocks updates, then
      reconciles.
    - Handoff flow when no PaymentPort is configured.
    """
    catalog = FakeCatalogPort()
    checkout_port = FakeCheckoutPort(catalog)
    payment_port = FakePaymentPort(mode="timeout")
    shop = Shop(
        catalog=catalog,
        checkout=checkout_port,
        payment=payment_port,
        keys=KeyRing(LocalSigner.generate(kid="k-shop")),
    )
    caps = shop.advertised_capabilities()
    assert "dev.ucp.shopping.catalog" in caps
    assert "dev.ucp.shopping.checkout" in caps
    assert "dev.ucp.shopping.cart" not in caps
    assert "dev.ucp.shopping.order" not in caps

    ctx_a = RequestContext(caller_profile_url="https://agent-a.example", trace_id="t1")
    ctx_b = RequestContext(caller_profile_url="https://agent-b.example", trace_id="t2")

    created = await shop.handle_operation(
        "create_checkout",
        {"checkout": {"line_items": [{"item": {"id": "sku-sneakers-42"}, "quantity": 1}]}},
        ctx_a,
    )
    cid = created["id"]

    with pytest.raises(AuthorizationError):
        await shop.handle_operation("get_checkout", {"id": cid}, ctx_b)

    checkout_port.mutate_total_for_test(cid, 99999)
    with pytest.raises(ConflictError, match="changed"):
        await shop.handle_operation(
            "complete_checkout", {"id": cid, "checkout": {"payment": fake_payment()}}, ctx_a
        )

    checkout_port.mutate_total_for_test(cid, 8900)
    res = await shop.handle_operation(
        "complete_checkout", {"id": cid, "checkout": {"payment": fake_payment()}}, ctx_a
    )
    assert res["status"] == "complete_in_progress"
    with pytest.raises(ConflictError, match="in progress"):
        await shop.handle_operation("update_checkout", {"id": cid, "checkout": {}}, ctx_a)

    reconciled = await shop.reconcile_checkout(cid, ctx_a)
    assert reconciled["status"] == "completed"

    handoff_shop = create_fake_shop(with_payment=False, handoff_base_url="https://shop.example/pay")
    esc = await handoff_shop.handle_operation(
        "create_checkout",
        {"checkout": {"line_items": [{"item": {"id": "sku-sneakers-42"}, "quantity": 1}]}},
        ctx_a,
    )
    assert esc["status"] == "requires_escalation"
    assert esc["continue_url"].startswith("https://shop.example/pay/")


async def test_outbox_webhook_signing_and_dispatch() -> None:
    shop_key = LocalSigner.generate(kid="wh-shop-1")
    keystore = KeyRing(shop_key)
    outbox = FakeOutboxStore()
    shop = Shop(
        catalog=FakeCatalogPort(),
        checkout=FakeCheckoutPort(),
        order=FakeOrderPort(),
        payment=FakePaymentPort(),
        keys=keystore,
        outbox=outbox,
    )
    ctx = RequestContext(
        caller_profile_url="https://agent.example",
        webhook_url="https://agent.example/webhooks/order",
    )
    chk = await shop.handle_operation(
        "create_checkout",
        {"checkout": {"line_items": [{"item": {"id": "sku-sneakers-42"}, "quantity": 1}]}},
        ctx,
    )
    await shop.handle_operation(
        "complete_checkout",
        {"id": chk["id"], "checkout": {"payment": fake_payment("tok")}},
        ctx,
    )
    assert len(await outbox.pending()) == 1

    delivered: list[tuple[dict[str, str], bytes]] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        delivered.append((dict(request.headers), request.content))
        return httpx2.Response(202)

    order_id = (await outbox.pending())[0].payload["order"]["id"]
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as http:
        sent = await dispatch_outbox(outbox, http=http, signer=keystore)
    assert sent == 1
    assert await outbox.pending() == []
    hdrs, body = delivered[0]
    ev = verify_order_webhook(
        url="https://agent.example/webhooks/order",
        headers=hdrs,
        body=body,
        signing_keys=published_jwks(keystore),
        merchant_host="shop.example",
        max_skew_seconds=None,
    )
    assert ev.order.id == order_id


async def test_shop_edge_cases_and_transport_errors() -> None:
    """Checks, in order:

    - Unconfigured ports raise unsupported.
    - CAS version conflict, update, cancel, pending/fail payments, reconciliation.
    - Pending payment keeps complete_in_progress.
    - Failed payment in reconciliation transitions to incomplete.
    - BUG-08: the declined attempt rolls back and is re-offered for another instrument.
    - MCP & REST error responses over ASGI.
    """
    empty_shop = Shop()
    ctx = RequestContext(caller_profile_url="https://agent.example")
    for op, payload in (
        ("search_catalog", {}),
        ("lookup_catalog", {}),
        ("get_product", {"catalog": {"id": "p1"}}),
        ("create_cart", {}),
        ("get_cart", {"id": "c1"}),
        ("update_cart", {"id": "c1"}),
        ("cancel_cart", {"id": "c1"}),
        ("create_checkout", {}),
        ("get_checkout", {"id": "c1"}),
        ("update_checkout", {"id": "c1"}),
        ("complete_checkout", {"id": "c1", "checkout": {"payment": fake_payment()}}),
        ("cancel_checkout", {"id": "c1"}),
        ("get_order", {"id": "o1"}),
        ("unknown_op", {}),
    ):
        with pytest.raises(UCPError):
            await empty_shop.handle_operation(op, payload, ctx)

    cat = FakeCatalogPort()
    chk_port = FakeCheckoutPort(cat)
    pay_port = FakePaymentPort(mode="pending")
    shop = Shop(
        catalog=cat,
        checkout=chk_port,
        payment=pay_port,
        keys=KeyRing(LocalSigner.generate(kid="k1")),
        handoff_base_url="https://shop.example/handoff",
    )
    created = await shop.handle_operation(
        "create_checkout",
        {"checkout": {"line_items": [{"item": {"id": "sku-sneakers-42"}, "quantity": 1}]}},
        ctx,
    )
    cid = created["id"]
    fetched = await shop.handle_operation("get_checkout", {"id": cid}, ctx)
    assert fetched["id"] == cid

    updated = await shop.handle_operation(
        "update_checkout",
        {"id": cid, "checkout": {"line_items": [{"item": {"id": "sku-jacket-m"}, "quantity": 1}]}},
        ctx,
    )
    assert updated["totals"][1]["amount"] == 14500

    with pytest.raises(ConflictError, match="version mismatch"):
        await shop.handle_operation(
            "update_checkout", {"id": cid, "checkout": {"version": 999}}, ctx
        )

    pending = await shop.handle_operation(
        "complete_checkout", {"id": cid, "checkout": {"payment": fake_payment("t")}}, ctx
    )
    assert pending["status"] == "complete_in_progress"
    still_pending = await shop.reconcile_checkout(cid, ctx)
    assert still_pending["status"] == "complete_in_progress"

    pay_port._records[str((await chk_port.load(cid, ctx)).payment_key)] = {"status": "failed"}
    escalated = await shop.reconcile_checkout(cid, ctx)
    assert escalated["status"] == "ready_for_complete"

    canceled = await shop.handle_operation("cancel_checkout", {"id": cid}, ctx)
    assert canceled["status"] == "canceled"

    agent = FakeAgentIdentity.create()
    pipeline = RequestPipeline(
        shop,
        profile_fetcher=StaticProfileFetcher({agent.profile_url: agent.profile_document()}),
        idempotency=FakeIdempotencyStore(),
    )
    mcp_app = mcp.create_app(shop, pipeline=pipeline, public_base_url="https://shop.example")
    rest_app = rest.create_app(shop, pipeline=pipeline, public_base_url="https://shop.example")
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=mcp_app)) as http:
        assert (await http.get("https://shop.example/nope")).status_code == 404
        bad_rpc = await http.post(
            "https://shop.example/mcp",
            json={"jsonrpc": "2.0", "id": "1", "method": "other"},
        )
        assert bad_rpc.json()["error"]["code"] == -32601
        bad_params = await http.post(
            "https://shop.example/mcp",
            json={"jsonrpc": "2.0", "id": "2", "method": "tools/call", "params": {}},
        )
        assert bad_params.json()["error"]["code"] == -32602

    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=rest_app)) as http:
        assert (await http.get("https://shop.example/ucp/unknown")).status_code == 404
        bad_json = await http.post(
            "https://shop.example/ucp/catalog/search",
            content=b"not-json",
            headers={"UCP-Agent": 'profile="https://agent.example"'},
        )
        assert bad_json.status_code == 415
