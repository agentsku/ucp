import json

import httpx2
import pytest

from ucp.client import DiscoveredShop, MerchantSession, UCPClient
from ucp.core import UCPError
from ucp.jose import JOSEError, LocalSigner, jws_verify
from ucp.protocol.policy import normalize_authority
from ucp.protocol.versions import _plain_text
from ucp.server import (
    MerchantServer,
    PipelineConfig,
    RequestPipeline,
    Shop,
)
from ucp.testing import (
    FakeCatalogPort,
    FakeCheckoutPort,
    create_fake_shop,
)
from ucp.transports import MCPTransport, mcp

AP2_EXTENSION = "dev.ucp.common.payment.ap2_mandate"  # sample extension name


"""Regression and branch-coverage tests for v0.2.0 security, AP2, and client updates."""


async def test_jose_crit_policy_authority_and_html_script_stripping() -> None:
    key = LocalSigner.generate(kid="k1")
    token = await forge_jws(key, {"crit": ["typ"], "typ": "JWT"})
    with pytest.raises(JOSEError, match=r"Forbidden|crit"):
        jws_verify(token, key.public_jwk())

    assert normalize_authority("http://shop.example:80") == "shop.example"
    assert normalize_authority("[2001:db8::1]:8443") == "[2001:db8::1]:8443"
    with pytest.raises(UCPError, match="authority"):
        normalize_authority("https:///no-host")
    with pytest.raises(UCPError, match="port"):
        normalize_authority("https://shop.example:bad")

    assert _plain_text("<p>Hello</p><script>alert(1)</script><style>.x{}</style> World") == (
        "Hello World"
    )


async def test_zero_dep_mcp_sse_origin_and_jsonrpc_edges() -> None:
    shop = create_fake_shop()
    app = mcp.create_app(shop, pipeline=RequestPipeline(shop, config=PipelineConfig.insecure_dev()))
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), base_url="https://shop.example"
    ) as http:
        # Cross-origin and malformed Origin rejected with 403
        for bad_origin in ("https://evil.example", "://bad"):
            forbidden = await http.post(
                "/mcp",
                headers={"Origin": bad_origin},
                json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            )
            assert forbidden.status_code == 403

        # Same-origin ping, server/discover, parse error, and invalid params
        ok_ping = await http.post(
            "/mcp",
            headers={"Origin": "https://shop.example"},
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )
        assert ok_ping.status_code == 200 and ok_ping.json()["result"] == {}
        disc = await http.post(
            "/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "server/discover"}
        )
        assert "2026-07-28" in disc.json()["result"]["supportedVersions"]
        bad_json = await http.post("/mcp", content=b"{bad")
        assert bad_json.status_code == 400 and bad_json.json()["error"]["code"] == -32700
        bad_params = await http.post(
            "/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": [1]}
        )
        assert bad_params.status_code == 400 and bad_params.json()["error"]["code"] == -32602

    # MCPTransport SSE event-stream decoding & isError=true handling
    def sse_handler(req: httpx2.Request) -> httpx2.Response:
        body = json.loads(req.content)
        op = body["params"]["name"]
        if op == "bad_sse":
            return httpx2.Response(
                200, headers={"content-type": "text/event-stream"}, content=b"data: {bad\n\n"
            )
        if op == "tool_err":
            payload = {
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "isError": True,
                    "structuredContent": {
                        "status": 409,
                        "messages": [{"type": "error", "code": "conflict", "content": "conflict"}],
                    },
                },
            }
            return httpx2.Response(200, json=payload)
        sse_msg = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {"structuredContent": {"products": []}},
            }
        )
        return httpx2.Response(
            200,
            headers={"content-type": "text/event-stream; charset=utf-8"},
            content=f"event: message\ndata: {sse_msg}\n\n".encode(),
        )

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(sse_handler)) as http:
        mt = MCPTransport(http, max_retries=0)
        res = await mt.invoke(
            endpoint="https://shop.example/mcp",
            operation="search_catalog",
            payload={},
            agent_profile_url="https://agent.example",
        )
        assert res == {"products": []}
        with pytest.raises(UCPError, match="SSE"):
            await mt.invoke(
                endpoint="https://shop.example/mcp",
                operation="bad_sse",
                payload={},
                agent_profile_url="https://agent.example",
            )
        with pytest.raises(UCPError, match="isError=true") as exc_info:
            await mt.invoke(
                endpoint="https://shop.example/mcp",
                operation="tool_err",
                payload={},
                agent_profile_url="https://agent.example",
            )
        assert exc_info.value.code == 409 and exc_info.value.reason == "conflict"


async def test_merchant_server_asgi_app_and_merchant_session() -> None:
    assert Shop is MerchantServer
    assert DiscoveredShop is MerchantSession

    key = LocalSigner.generate(kid="ms-1")
    catalog = FakeCatalogPort()
    server = MerchantServer(
        catalog=catalog,
        checkout=FakeCheckoutPort(catalog),
        signer=key,
    )
    assert server.signer is key
    rotated = LocalSigner.generate(kid="ms-2")
    server.signer = rotated
    assert server.signer is rotated

    app = server.asgi_app(
        public_base_url="https://shop.example",
        config=PipelineConfig.insecure_dev(),
    )
    async with (
        httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as http,
        UCPClient(agent_profile_url="https://agent.example/.well-known/ucp", http=http) as client,
    ):
        session = await client.connect("https://shop.example")
        assert isinstance(session, MerchantSession)
        assert session.version == "2026-08-25"
        assert session.transport in ("mcp", "rest")
        assert session.supports(AP2_EXTENSION) is False
        raw = await session.call_tool("search_catalog", {"catalog": {"query": "sneakers"}})
        assert raw["products"]
        refreshed = await session.refresh()
        assert refreshed is session and refreshed.host == "shop.example"


async def forge_jws(key, header: dict, payload: bytes = b"{}") -> str:
    """Sign an arbitrary protected header (bypassing jws_sign's header policy)."""
    from ucp.jose import b64url_encode, json_compact

    h = b64url_encode(json_compact({**header, "alg": key.alg, "kid": key.kid}))
    p = b64url_encode(payload)
    return f"{h}.{p}.{b64url_encode(await key.sign(f'{h}.{p}'.encode()))}"
